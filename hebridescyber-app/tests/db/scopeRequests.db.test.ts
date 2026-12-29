// @vitest-environment node
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type Actor, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-0000-0000-000000000001";
const ADMIN = "aaaaaaaa-0000-0000-0000-000000000002";
const SECOND = "aaaaaaaa-0000-0000-0000-000000000003";
const E1 = "e1000000-0000-0000-0000-000000000001";
const E2 = "e2000000-0000-0000-0000-000000000002";
const TERMS = JSON.stringify({ windowStart: "x" });

describe.skipIf(!DB_TESTS_ENABLED)("adding a system to a running test (real Postgres)", () => {
  let db: TestDb;
  const q = async (sql: string, args: unknown[] = []) => (await db.pool.query(sql, args)).rows;
  const call = async (sql: string, args: unknown[]) => (await q(`select ${sql} as result`, args))[0].result;
  const ask = (host = "new.test", by = ADMIN, id = E1) => call("ask_scope_add($1, $2, 'Forgot it', $3, null)", [id, host, by]);
  const sign = (request: string, by = OWNER, expires = "now() + interval '20 days'", id = E1) => call(`sign_scope_add($1, $2, $3, 'I agree', $4, ${expires})`, [id, request, by, TERMS]);
  const approve = (request: string, by = SECOND, id = E1) => call("approve_scope_add($1, $2, $3)", [id, request, by]);
  const end = (request: string, status: string, by = SECOND) => call("end_scope_add($1, $2, $3, $4, null)", [E1, request, by, status]);
  const takeOut = (host: string) => call("take_system_out($1, $2, 'slow', $3)", [E1, host, OWNER]);
  const signed = async (host = "new.test", by = ADMIN) => {
    const { id } = await ask(host, by);
    expect(await sign(id)).toMatchObject({ outcome: "signed" });
    return id as string;
  };
  const inScope = async () => (await q("select host from engagement_scope_hosts where engagement_id = $1 and included and removed_at is null order by host", [E1])).map((r) => r.host);
  const permissions = () => q("select target_host, engagement_id, scope, authorized_by from offensive_scan_authorizations where revoked_at is null order by target_host");
  const status = async (id: string) => (await q("select status from engagement_scope_requests where id = $1", [id]))[0].status;
  const versions = () => q("select version, kind, host, in_scope, excluded, taken_out, asked_by, signed_by, approved_by from engagement_scope_versions where engagement_id = $1 order by version", [E1]);

  beforeAll(async () => {
    db = await createTestDb();
    for (const [i, id] of [OWNER, ADMIN, SECOND].entries()) await q("insert into auth.users (id, email) values ($1, $2)", [id, `u${i}@example.test`]);
  });
  afterAll(async () => {
    await db?.drop();
  });
  beforeEach(async () => {
    await q("delete from offensive_scan_authorizations");
    await q("delete from engagements");
    for (const [id, ref] of [[E1, "one"], [E2, "two"]])
      await q("insert into engagements (id, owner, reference, created_by, state, window_start, window_end, expires_at) values ($1, $2, $3, $4, 'scoped', now() - interval '1 day', now() + interval '10 days', now() + interval '12 days')", [id, OWNER, ref, ADMIN]);
    for (const [host, included] of [["a.test", true], ["left-out.test", false]] as const)
      await q("insert into engagement_scope_hosts (engagement_id, owner, host, included, added_by, trust_group) values ($1, $2, $3, $4, $5, 'web')", [E1, OWNER, host, included, ADMIN]);
    await q("insert into offensive_scan_authorizations (owner, target_host, authorized_by, scope, engagement_id) values ($1, 'a.test', $1, 'first', $2)", [OWNER, E1]);
    await q("update engagements set state = 'authorised', approved_by = $1", [SECOND]);
    await q("update engagements set state = 'in_window'");
  });

  it("is in the test only once it is asked for, signed and approved", async () => {
    const asked = await ask();
    expect(asked).toMatchObject({ outcome: "asked", put_back: false });
    expect(await inScope()).toEqual(["a.test"]);
    expect(await approve(asked.id)).toEqual({ outcome: "not_signed" });
    await sign(asked.id);
    expect(await inScope()).toEqual(["a.test"]);
    expect(await permissions()).toHaveLength(1);

    expect(await approve(asked.id)).toMatchObject({ outcome: "approved", host: "new.test", version: 2 });
    expect(await inScope()).toEqual(["a.test", "new.test"]);
    expect(await permissions()).toContainEqual({ target_host: "new.test", engagement_id: E1, scope: "I agree", authorized_by: OWNER });
    expect(await q("select joined_at is not null as joined from engagement_scope_hosts where host = 'new.test'")).toEqual([{ joined: true }]);
    expect(await status(asked.id)).toBe("approved");
  });

  it("keeps every version of the scope, with who agreed to it", async () => {
    await approve(await signed());
    await takeOut("a.test");
    const all = await versions();
    expect(all).toMatchObject([
      { version: 1, kind: "authorised", host: null, in_scope: ["a.test"], excluded: ["left-out.test"], taken_out: [], approved_by: SECOND },
      { version: 2, kind: "added", host: "new.test", in_scope: ["a.test", "new.test"], asked_by: ADMIN, signed_by: OWNER, approved_by: SECOND },
      { version: 3, kind: "taken_out", host: "a.test", in_scope: ["new.test"], excluded: ["left-out.test"], taken_out: ["a.test"], asked_by: OWNER },
    ]);
    await takeOut("a.test");
    expect(await versions()).toHaveLength(3);
    await expect(q("update engagement_scope_versions set in_scope = '{}'")).rejects.toThrow(/cannot be changed/);
    await expect(q("delete from engagement_scope_versions")).rejects.toThrow(/cannot be changed/);
  });

  it("remembers when one that is taken out again had joined", async () => {
    await approve(await signed());
    await takeOut("new.test");
    expect(await q("select count(distinct joined_at)::int as dates, count(joined_at)::int as rows from engagement_scope_hosts where host = 'new.test'")).toEqual([{ dates: 1, rows: 2 }]);
  });

  it("puts back one that was taken out, keeping the history and its group, but not its sign-ins", async () => {
    await q("insert into engagement_secrets (engagement_id, owner, kind, host, label, secret_sealed) values ($1, $2, 'for_testing', 'a.test', 'L', 'enc:v1:x')", [E1, OWNER]);
    await takeOut("a.test");
    const { id, put_back } = await ask("a.test");
    expect(put_back).toBe(true);
    await sign(id);
    expect(await approve(id)).toMatchObject({ outcome: "approved" });
    expect(await inScope()).toEqual(["a.test"]);
    expect((await versions()).at(-1)).toMatchObject({ kind: "put_back", taken_out: [] });
    expect(await q("select trust_group from engagement_scope_hosts where host = 'a.test' and removed_at is null")).toEqual([{ trust_group: "web" }]);
    expect(await q("select count(*)::int as n from engagement_scope_hosts where host = 'a.test' and taken_out_at is not null and removed_at is not null")).toEqual([{ n: 1 }]);
    expect(await q("select secret_sealed from engagement_secrets")).toEqual([{ secret_sealed: null }]);
  });

  it("refuses one that is already in, was ruled out from the start, or is already asked for", async () => {
    expect(await ask("a.test")).toEqual({ outcome: "already_in" });
    expect(await ask("left-out.test")).toEqual({ outcome: "ruled_out" });
    await ask();
    expect(await ask()).toEqual({ outcome: "already_asked" });
    expect(await ask("new.test", ADMIN, "e9000000-0000-0000-0000-000000000009")).toEqual({ outcome: "not_found" });
  });

  it("needs someone other than whoever asked, and never the customer, to approve", async () => {
    const byAdmin = await signed();
    expect(await approve(byAdmin, ADMIN)).toEqual({ outcome: "same_person" });
    expect(await approve(byAdmin, OWNER)).toEqual({ outcome: "same_person" });
    const byCustomer = await signed("other.test", OWNER);
    expect(await approve(byCustomer, OWNER)).toEqual({ outcome: "same_person" });
    expect(await inScope()).toEqual(["a.test"]);
    expect(await approve(byCustomer, ADMIN)).toMatchObject({ outcome: "approved" });
  });

  it("can only be signed by the customer, once", async () => {
    const { id } = await ask();
    expect(await sign(id, ADMIN)).toEqual({ outcome: "not_owner" });
    await sign(id);
    expect(await sign(id)).toEqual({ outcome: "not_open" });
  });

  it.each(["refused", "withdrawn"])("one that is %s can't be signed or approved, and can be asked for again", async (how) => {
    const id = await signed();
    expect(await end(id, how)).toMatchObject({ outcome: "ended" });
    expect(await end(id, how)).toEqual({ outcome: "not_open" });
    expect(await sign(id)).toEqual({ outcome: "not_open" });
    expect(await approve(id)).toEqual({ outcome: "not_open" });
    expect(await inScope()).toEqual(["a.test"]);
    expect(await ask()).toMatchObject({ outcome: "asked" });
  });

  it.each(["booked", "scoped", "reported", "closed", "aborted"])("does nothing when the engagement is %s, and an open request lapses", async (state) => {
    const id = await signed();
    await q("update engagements set state = $2 where id = $1", [E1, state]);
    expect(await status(id)).toBe("lapsed");
    expect(await approve(id)).toEqual({ outcome: "not_running", state });
    expect(await ask("x.test")).toEqual({ outcome: "not_running", state });
    expect(await inScope()).toEqual(["a.test"]);
  });

  it("lapses when the customer stops the test, and nothing is left authorised", async () => {
    const id = await signed();
    await call("abort_engagement($1, 'stop')", [E1]);
    expect(await status(id)).toBe("lapsed");
    expect(await permissions()).toEqual([]);
  });

  it("does nothing once the window has ended", async () => {
    const id = await signed();
    await q("update engagements set window_end = now() - interval '1 minute' where id = $1", [E1]);
    expect(await approve(id)).toEqual({ outcome: "ended" });
    expect(await ask("x.test")).toEqual({ outcome: "ended" });
  });

  it("won't use a signature that has run out", async () => {
    const { id } = await ask();
    await sign(id, OWNER, "now() + interval '1 second'");
    await q("update engagement_scope_requests set authorisation_expires_at = now() - interval '1 second' where id = $1", [id]);
    expect(await approve(id)).toEqual({ outcome: "signature_expired" });
    expect(await inScope()).toEqual(["a.test"]);
  });

  it("leaves a permission alone that another running test depends on, and replaces any other", async () => {
    await q("insert into offensive_scan_authorizations (owner, target_host, authorized_by, scope, engagement_id) values ($1, 'new.test', $1, 'theirs', $2)", [OWNER, E2]);
    const id = await signed();
    expect(await approve(id)).toEqual({ outcome: "in_another_test" });
    expect(await inScope()).toEqual(["a.test"]);
    await q("update engagements set state = 'closed' where id = $1", [E2]);
    expect(await approve(id)).toMatchObject({ outcome: "approved" });
    expect((await permissions()).map((p) => p.scope)).toEqual(["first", "I agree"]);
  });

  it("can't be reached through another engagement's id", async () => {
    const { id } = await ask();
    expect(await sign(id, OWNER, "now() + interval '1 day'", E2)).toEqual({ outcome: "not_open" });
    await sign(id);
    expect(await approve(id, SECOND, E2)).toEqual({ outcome: "not_open" });
  });

  it("adds it once when two people approve at the same moment", async () => {
    const id = await signed("new.test", OWNER);
    const both = await Promise.all([approve(id, ADMIN), approve(id, SECOND)]);
    expect(both.map((r) => r.outcome).sort()).toEqual(["approved", "not_open"]);
    expect(await versions()).toHaveLength(2);
  });

  it("a stop and an approval take turns: nothing is left authorised either way", async () => {
    for (let i = 0; i < 5; i++) {
      const id = await signed(`race${i}.test`);
      await Promise.all([approve(id), call("abort_engagement($1, null)", [E1])]);
      expect(await permissions()).toEqual([]);
      await q("update engagements set state = 'in_window', aborted_at = null where id = $1", [E1]);
    }
  });

  it("goes with the engagement and the account", async () => {
    await approve(await signed());
    await q("delete from offensive_scan_authorizations");
    await q("delete from engagements where id = $1", [E1]);
    expect(await q("select 1 from engagement_scope_versions where engagement_id = $1 union all select 1 from engagement_scope_requests where engagement_id = $1", [E1])).toEqual([]);
  });

  it.each(["anon", "authenticated"] as const)("can't be read or called by %s", async (role) => {
    const { id } = await ask();
    const actor: Actor = role === "anon" ? { role } : { role, uid: OWNER };
    for (const [sql, args] of [
      ["select ask_scope_add($1, 'x.test', 'why', $2, null)", [E1, OWNER]],
      ["select sign_scope_add($1, $2, $3, 'w', '{}', now())", [E1, id, OWNER]],
      ["select approve_scope_add($1, $2, $3)", [E1, id, SECOND]],
      ["select end_scope_add($1, $2, $3, 'refused', null)", [E1, id, SECOND]],
      ["select record_scope_version($1, 'added', null, null, null, null)", [E1]],
    ] as Array<[string, unknown[]]>)
      expect((await asActor(db, actor, (c) => attempt(c, sql, args))).code, sql).toBe("42501");
    for (const table of ["engagement_scope_requests", "engagement_scope_versions"]) {
      const r = await asActor(db, actor, (c) => attempt(c, `select * from ${table}`));
      expect(r.code === "42501" || r.rows?.length === 0, table).toBe(true);
    }
  });
});
