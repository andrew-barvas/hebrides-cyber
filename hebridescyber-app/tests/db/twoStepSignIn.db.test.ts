// @vitest-environment node
// Migration 116: someone who turned on two-step sign-in gets nothing from the
// database until this session has completed the second step.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, readMigration, type Actor, type TestDb } from "./harness";

const F = "aaaaaaaa-0000-0000-0000-0000000000f1"; // has a verified factor
const U = "bbbbbbbb-0000-0000-0000-0000000000f2"; // started enrolling, never finished
const N = "cccccccc-0000-0000-0000-0000000000f3"; // no factor; member of F's team
const TM = "dddddddd-0000-0000-0000-0000000000f4"; // has a verified factor; member of N's team

const POLICY = "Two-step sign-in must be complete";
/** Anyone can read these without signing in, so there is nothing to protect. Nothing private belongs here. */
const PUBLIC_TABLES = ["blog_posts", "rbac_permissions"];

const as = (uid: string, aal?: "aal1" | "aal2"): Actor => ({ role: "authenticated", uid, aal });
const scansOf = (db: TestDb, actor: Actor, owner: string) =>
  asActor(db, actor, async (c) => (await c.query("select id from scans where owner = $1", [owner])).rowCount);

describe.skipIf(!DB_TESTS_ENABLED)("two-step sign-in in the database", () => {
  let db: TestDb;

  beforeAll(async () => {
    db = await createTestDb();
    const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
    for (const [id, name] of [[F, "f"], [U, "u"], [N, "n"], [TM, "tm"]]) {
      await q("insert into auth.users (id, email) values ($1, $2)", [id, `${name}@example.test`]);
      await q("insert into scans (owner, target_url) values ($1, 'https://x.test')", [id]);
    }
    await q("insert into auth.mfa_factors (user_id, status) values ($1, 'verified'), ($1, 'unverified'), ($2, 'unverified'), ($3, 'verified')", [F, U, TM]);
    for (const [owner, member] of [[F, N], [N, TM]]) {
      const team = await q("insert into teams (owner_id, name) values ($1, 't') returning id", [owner]);
      await q("insert into team_members (team_id, user_id) values ($1, $2)", [team.rows[0].id, member]);
    }
    await q("insert into blog_posts (slug, title, excerpt, body, status, published_at) values ('p', 'P', 'e', 'b', 'published', now())");
  }, 120_000);

  afterAll(async () => {
    await db?.drop();
  });

  it("guards every table a signed-in person can reach, apart from the public ones", async () => {
    const { rows } = await db.pool.query(
      `select t.tablename,
              exists (
                select 1 from pg_policies g
                where g.schemaname = 'public' and g.tablename = t.tablename and g.policyname = $1
                  and g.permissive = 'RESTRICTIVE' and g.cmd = 'ALL' and g.roles = '{authenticated}'
                  and g.qual like '%session_meets_two_factor()%' and g.with_check like '%session_meets_two_factor()%'
              ) as guarded
       from (select distinct tablename from pg_policies
             where schemaname = 'public' and permissive = 'PERMISSIVE' and roles && '{public,authenticated}'::name[]) t
       order by 1`,
      [POLICY],
    );
    expect(rows.length).toBeGreaterThan(70);
    expect(rows.filter((r) => !r.guarded).map((r) => r.tablename)).toEqual(PUBLIC_TABLES);
  });

  it("has no table without RLS, and no view that would go round the rule", async () => {
    const { rows } = await db.pool.query(
      `select relname from pg_class where relnamespace = 'public'::regnamespace
       and ((relkind in ('r', 'p') and not relrowsecurity)
         or (relkind = 'v' and not coalesce('security_invoker=true' = any(reloptions) or 'security_invoker=on' = any(reloptions), false))
         or relkind = 'm')`,
    );
    expect(rows).toEqual([]);
  });

  it("refuses reads and writes after only the first step", async () => {
    for (const half of [as(F, "aal1"), as(F)]) {
      await asActor(db, half, async (c) => {
        for (const table of ["scans", "users", "subscriptions", "teams"]) {
          expect((await c.query(`select 1 from ${table}`)).rowCount, table).toBe(0);
        }
        expect((await attempt(c, "insert into verifications (owner, domain, token) values ($1, 'x.test', 't')", [F])).code).toBe("42501");
        expect((await c.query("update users set full_name = 'x' where id = $1", [F])).rowCount).toBe(0);
        expect((await c.query("delete from scans where owner = $1", [F])).rowCount).toBe(0);
      });
    }
  });

  it("changes nothing once the second step is done", async () => {
    expect(await scansOf(db, as(F, "aal2"), F)).toBe(1);
    await asActor(db, as(F, "aal2"), async (c) => {
      expect((await c.query("update users set full_name = 'x' where id = $1", [F])).rowCount).toBe(1);
    });
  });

  it("changes nothing for people without a finished factor", async () => {
    expect(await scansOf(db, as(N, "aal1"), N)).toBe(1);
    expect(await scansOf(db, as(U, "aal1"), U)).toBe(1);
  });

  it("asks the person signed in, not the owner of the data", async () => {
    // The owner has a factor, the member doesn't.
    expect(await scansOf(db, as(N, "aal1"), F)).toBe(1);
    // The member has one, the owner doesn't.
    expect(await scansOf(db, as(TM, "aal1"), N)).toBe(0);
    expect(await scansOf(db, as(TM, "aal2"), N)).toBe(1);
  });

  it("leaves published posts, visitors and the server alone", async () => {
    const posts = (actor: Actor) => asActor(db, actor, async (c) => (await c.query("select 1 from blog_posts")).rowCount);
    expect(await posts(as(F, "aal1"))).toBe(1);
    expect(await posts({ role: "anon" })).toBe(1);
    expect(await scansOf(db, { role: "anon" }, F)).toBe(0);
    expect(await scansOf(db, { role: "service_role" }, F)).toBe(1);
  });

  it("lets signed-in people run the check but not read the factors, and visitors do neither", async () => {
    await asActor(db, as(F, "aal1"), async (c) => {
      expect((await c.query("select public.session_meets_two_factor() as ok")).rows[0].ok).toBe(false);
      expect((await attempt(c, "select 1 from auth.mfa_factors")).code).toBe("42501");
    });
    await asActor(db, { role: "anon" }, async (c) => {
      expect((await attempt(c, "select public.session_meets_two_factor()")).code).toBe("42501");
    });
  });

  it("applies the rule to a table that gained its policy later, when run again", async () => {
    await db.pool.query("create table later_t (owner uuid); alter table later_t enable row level security; create policy p on later_t for select using (auth.uid() = owner)");
    await db.pool.query(readMigration("116_two_step_sign_in.sql"));
    const { rowCount } = await db.pool.query("select 1 from pg_policies where tablename = 'later_t' and policyname = $1", [POLICY]);
    expect(rowCount).toBe(1);
    await db.pool.query("drop table later_t");
  });
});
