// @vitest-environment node
// Migration 146: a sign-in that has been ended reads nothing from the database,
// and a team that asks for two-step sign-in turns away members without it.
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, readMigration, type Actor, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-0000-0000-0000000000a1";
const PLAIN = "bbbbbbbb-0000-0000-0000-0000000000a2"; // member, no authenticator
const READY = "cccccccc-0000-0000-0000-0000000000a3"; // member, authenticator set up
const HALF = "dddddddd-0000-0000-0000-0000000000a4"; // member, started setting one up
const LIVE = "11111111-0000-0000-0000-0000000000a1";
const OTHER = "11111111-0000-0000-0000-0000000000a2";
const ENDED = "11111111-0000-0000-0000-0000000000a3"; // never in auth.sessions
const THEIRS = "11111111-0000-0000-0000-0000000000a4"; // READY's

const as = (uid: string, more: { aal?: "aal1" | "aal2"; session?: string } = {}): Actor => ({ role: "authenticated", uid, ...more });
const SERVER: Actor = { role: "service_role" };

describe.skipIf(!DB_TESTS_ENABLED)("ending a sign-in, and two-step sign-in for a team", () => {
  let db: TestDb;
  let team: string;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
  const seen = (actor: Actor, sql: string, params: unknown[] = []) => asActor(db, actor, async (c) => (await c.query(sql, params)).rowCount);
  const ownersScans = (actor: Actor) => seen(actor, "select 1 from scans where owner = $1", [OWNER]);
  const askFrom = (when: string | null) => q("update teams set two_step_required_from = now() + $2::interval where id = $1", [team, when]);

  beforeAll(async () => {
    db = await createTestDb();
    for (const [id, name] of [[OWNER, "owner"], [PLAIN, "plain"], [READY, "ready"], [HALF, "half"]]) {
      await q("insert into auth.users (id, email) values ($1, $2)", [id, `${name}@example.test`]);
      await q("insert into scans (owner, target_url) values ($1, 'https://x.test')", [id]);
    }
    await q("insert into auth.mfa_factors (user_id, status) values ($1, 'verified'), ($2, 'unverified')", [READY, HALF]);
    team = (await q("insert into teams (owner_id, name) values ($1, 't') returning id", [OWNER])).rows[0].id;
    for (const m of [PLAIN, READY, HALF]) await q("insert into team_members (team_id, user_id) values ($1, $2)", [team, m]);
  }, 120_000);

  beforeEach(async () => {
    await askFrom(null);
    await q("delete from auth.sessions");
    await q(
      `insert into auth.sessions (id, user_id, created_at, refreshed_at, user_agent, aal) values
       ($1, $4, now() - interval '3 days', (now() at time zone 'utc') - interval '1 hour', 'Firefox', 'aal2'),
       ($2, $4, now() - interval '2 days', null, null, 'aal1'),
       ($3, $5, now(), null, null, 'aal2')`,
      [LIVE, OTHER, THEIRS, OWNER, READY],
    );
  });

  afterAll(async () => {
    await db?.drop();
  });

  it("stops an ended sign-in at once, though its token hasn't expired", async () => {
    expect(await ownersScans(as(OWNER, { session: LIVE }))).toBe(1);
    expect(await ownersScans(as(OWNER, { session: ENDED }))).toBe(0);
    // Someone else's sign-in doesn't stand in for your own.
    expect(await ownersScans(as(OWNER, { session: THEIRS }))).toBe(0);
    await asActor(db, as(OWNER, { session: ENDED }), async (c) => {
      expect((await c.query("update users set full_name = 'x' where id = $1", [OWNER])).rowCount).toBe(0);
    });
  });

  it("stops a sign-in 30 days after it began, and the nightly job removes it", async () => {
    const began = (ago: string) => q("update auth.sessions set created_at = now() - $2::interval, refreshed_at = now() at time zone 'utc' where id = $1", [LIVE, ago]);
    await began("29 days 23 hours");
    expect(await ownersScans(as(OWNER, { session: LIVE }))).toBe(1);
    await began("30 days");
    expect(await ownersScans(as(OWNER, { session: LIVE }))).toBe(0);
    // Its owner can still see it until it is removed.
    expect(await seen(SERVER, "select * from account_sessions($1)", [OWNER])).toBe(2);
    await asActor(db, SERVER, async (c) => {
      expect((await c.query("select delete_old_sign_ins() as n")).rows[0].n).toBe(1);
      expect((await c.query("select * from account_sessions($1)", [OWNER])).rows.map((r) => r.id)).toEqual([OTHER]);
    });
  });

  it("still asks for the second step on a live sign-in", async () => {
    expect(await seen(as(READY, { session: THEIRS, aal: "aal1" }), "select 1 from scans")).toBe(0);
    expect(await ownersScans(as(READY, { session: THEIRS, aal: "aal2" }))).toBe(1);
  });

  it("lists one person's sign-ins, newest use first, leaving out expired ones", async () => {
    await q("insert into auth.sessions (user_id, not_after) values ($1, now() - interval '1 minute')", [OWNER]);
    const rows = await asActor(db, SERVER, async (c) => (await c.query("select * from account_sessions($1)", [OWNER])).rows);
    expect(rows.map((r) => [r.id, r.user_agent, r.two_step])).toEqual([[LIVE, "Firefox", true], [OTHER, null, false]]);
    const hourAgo = Date.now() - 3_600_000;
    expect(Math.abs(rows[0].last_active.getTime() - hourAgo)).toBeLessThan(60_000);
  });

  it("ends one sign-in, or every other one, and never anybody else's", async () => {
    const end = (session: string | null, keep: string) =>
      asActor(db, SERVER, async (c) => {
        const n = (await c.query("select end_account_sessions($1, $2, $3) as n", [OWNER, session, keep])).rows[0].n;
        return [n, (await c.query("select account_sessions($1) as s", [OWNER])).rowCount, (await c.query("select account_sessions($1) as s", [READY])).rowCount];
      });
    expect(await end(OTHER, LIVE)).toEqual([1, 1, 1]);
    expect(await end(null, LIVE)).toEqual([1, 1, 1]);
    expect(await end(THEIRS, LIVE)).toEqual([0, 2, 1]);
    // The one being used is signed out the ordinary way.
    expect(await end(LIVE, LIVE)).toEqual([0, 2, 1]);
  });

  it("changes nothing for a team that doesn't ask, or before its date", async () => {
    for (const when of [null, "1 day"]) {
      await askFrom(when);
      expect(await ownersScans(as(PLAIN))).toBe(1);
      expect(await ownersScans(as(READY, { aal: "aal2" }))).toBe(1);
    }
  });

  it("from its date, shows a member without two-step sign-in nothing of the team's", async () => {
    await askFrom("-1 minute");
    for (const uid of [PLAIN, HALF]) {
      expect(await ownersScans(as(uid)), "scans").toBe(0);
      expect(await seen(as(uid), "select 1 from teams"), "teams").toBe(0);
      expect(await seen(as(uid), "select 1 from users where id = $1", [OWNER]), "the owner's profile").toBe(0);
      expect(await seen(as(uid), "select 1 from team_members where user_id <> $1", [uid]), "the other members").toBe(0);
      expect(await asActor(db, as(uid), async (c) => (await c.query("select caller_can_view_owner($1) as ok", [OWNER])).rows[0].ok)).toBe(false);
      // Their own account is untouched.
      expect(await seen(as(uid), "select 1 from scans where owner = $1", [uid])).toBe(1);
    }
    expect(await ownersScans(as(READY, { aal: "aal2" }))).toBe(1);
    expect(await ownersScans(as(READY, { aal: "aal1" }))).toBe(0);
  });

  it("never locks the owner out of their own account", async () => {
    await askFrom("-1 minute");
    expect(await ownersScans(as(OWNER))).toBe(1);
    expect(await seen(as(OWNER), "select 1 from team_members")).toBe(3);
  });

  it("tells the server who still has to set it up", async () => {
    await asActor(db, SERVER, async (c) => {
      const ids = (await c.query("select team_members_without_two_step($1) as id", [team])).rows.map((r) => r.id);
      expect(ids.sort()).toEqual([PLAIN, HALF].sort());
      expect((await c.query("select has_two_step($1) as a, has_two_step($2) as b, has_two_step($3) as c", [READY, HALF, PLAIN])).rows[0]).toEqual({ a: true, b: false, c: false });
    });
  });

  it("keeps the server's functions, and the sign-ins themselves, from everyone else", async () => {
    for (const actor of [as(OWNER, { session: LIVE }), { role: "anon" } as Actor]) {
      await asActor(db, actor, async (c) => {
        for (const call of ["account_sessions($1)", "end_account_sessions($1, null, null)", "team_members_without_two_step($1)", "has_two_step($1)"]) {
          expect((await attempt(c, `select ${call}`, [OWNER])).code, call).toBe("42501");
        }
        expect((await attempt(c, "select 1 from auth.sessions")).code).toBe("42501");
        expect((await attempt(c, "update teams set two_step_required_from = null")).rowCount ?? 0).toBe(0);
      });
    }
  });

  it("can be run again, and refuses a role that couldn't end sign-ins", async () => {
    const sql = readMigration("146_sessions_and_team_two_step.sql");
    await db.pool.query(sql);
    const c = await db.pool.connect();
    try {
      await c.query("begin");
      await c.query("grant select on auth.sessions to service_role");
      await c.query("set local role service_role");
      await expect(c.query(sql)).rejects.toThrow("cannot read and end sign-ins");
    } finally {
      await c.query("rollback");
      c.release();
    }
  });
});
