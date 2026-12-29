// @vitest-environment node
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type Actor, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-0000-0000-000000000001";
const ENGAGEMENT = "e1000000-0000-0000-0000-000000000001";
const OTHER = "e2000000-0000-0000-0000-000000000002";
const TAKE_OUT = "select take_system_out($1, $2, $3, $4) as result";

describe.skipIf(!DB_TESTS_ENABLED)("take_system_out() (real Postgres)", () => {
  let db: TestDb;
  const q = async (sql: string, args: unknown[] = []) => (await db.pool.query(sql, args)).rows;
  const takeOut = async (host = "a.test", id = ENGAGEMENT, reason: string | null = "slow") => (await q(TAKE_OUT, [id, host, reason, OWNER]))[0].result;
  const live = () => q("select host, included, taken_out_at is not null as out, taken_out_reason as why from engagement_scope_hosts where engagement_id = $1 and removed_at is null order by host", [ENGAGEMENT]);

  beforeAll(async () => {
    db = await createTestDb();
    await q("insert into auth.users (id, email) values ($1, 'owner@example.test')", [OWNER]);
  });

  afterAll(async () => {
    await db?.drop();
  });

  beforeEach(async () => {
    await q("delete from offensive_scan_authorizations");
    await q("delete from engagements");
    await q("insert into engagements (id, owner, reference, created_by, state) values ($1, $2, 'one', $2, 'in_window'), ($3, $2, 'two', $2, 'in_window')", [ENGAGEMENT, OWNER, OTHER]);
    for (const [e, host, included] of [[ENGAGEMENT, "a.test", true], [ENGAGEMENT, "b.test", true], [ENGAGEMENT, "left-out.test", false], [OTHER, "a.test", true]] as const)
      await q("insert into engagement_scope_hosts (engagement_id, owner, host, included, added_by) values ($1, $2, $3, $4, $2)", [e, OWNER, host, included]);
    // One live authorisation a host, whichever engagement it was signed for.
    await q("insert into offensive_scan_authorizations (owner, target_host, authorized_by, scope, engagement_id) select $1, h, $1, 'test', $2 from unnest(array['a.test', 'b.test']) h", [OWNER, ENGAGEMENT]);
  });

  it("rules out that system alone, keeps the row it replaced, and says when and why", async () => {
    expect(await takeOut()).toEqual({ outcome: "taken_out", authorisations_revoked: 1, simulations_withdrawn: 0, sign_ins_erased: 0 });
    expect(await live()).toEqual([
      { host: "a.test", included: false, out: true, why: "slow" },
      { host: "b.test", included: true, out: false, why: null },
      { host: "left-out.test", included: false, out: false, why: null },
    ]);
    expect(await q("select included from engagement_scope_hosts where engagement_id = $1 and host = 'a.test' and removed_at is not null", [ENGAGEMENT])).toEqual([{ included: true }]);
    expect(await q("select target_host, revoked_at is not null as revoked from offensive_scan_authorizations order by target_host")).toEqual([{ target_host: "a.test", revoked: true }, { target_host: "b.test", revoked: false }]);
    expect(await q("select state from engagements where id = $1", [ENGAGEMENT])).toEqual([{ state: "in_window" }]);
    expect(await q("select included from engagement_scope_hosts where engagement_id = $1 and removed_at is null", [OTHER])).toEqual([{ included: true }]);
  });

  it("withdraws only the open plans that include it", async () => {
    for (const [host, status] of [["a.test", "planned"], ["a.test", "superseded"], ["b.test", "accepted"]])
      await q("insert into exploit_simulations (owner, engagement_id, requested_by, plan, status, model_version) values ($1, $2, $1, $3, $4, 'exp-v1')", [OWNER, ENGAGEMENT, JSON.stringify({ items: [{ host: "b.test" }, { host, checkId: "x" }] }), status]);
    expect(await takeOut()).toMatchObject({ simulations_withdrawn: 1 });
    expect((await q("select status from exploit_simulations order by status")).map((r) => r.status)).toEqual(["accepted", "superseded", "withdrawn"]);
  });

  it("erases the sign-ins given for it, and keeps a password found there", async () => {
    for (const [host, kind] of [["a.test", "for_testing"], ["a.test", "found"], ["b.test", "for_testing"]])
      await q("insert into engagement_secrets (engagement_id, owner, kind, host, label, secret_sealed) values ($1, $2, $3, $4, 'L', 'enc:v1:x')", [ENGAGEMENT, OWNER, kind, host]);
    expect(await takeOut()).toMatchObject({ sign_ins_erased: 1 });
    expect(await q("select host, kind from engagement_secrets where secret_sealed is null")).toEqual([{ host: "a.test", kind: "for_testing" }]);
  });

  it("is safe to ask for twice, keeping the first date and reason, and revokes anything signed since", async () => {
    await takeOut();
    const before = await q("select taken_out_at from engagement_scope_hosts where host = 'a.test' and taken_out_at is not null");
    await q("insert into offensive_scan_authorizations (owner, target_host, authorized_by, scope, engagement_id) values ($1, 'a.test', $1, 'test', $2)", [OWNER, ENGAGEMENT]);
    expect(await takeOut("a.test", ENGAGEMENT, "again")).toMatchObject({ outcome: "already_out", authorisations_revoked: 1 });
    expect(await q("select taken_out_at from engagement_scope_hosts where host = 'a.test' and taken_out_at is not null")).toEqual(before);
    expect((await live())[0].why).toBe("slow");
  });

  it("changes nothing for a system that isn't listed, or an engagement that isn't there", async () => {
    expect(await takeOut("c.test")).toEqual({ outcome: "not_listed" });
    expect(await takeOut("a.test", "e9000000-0000-0000-0000-000000000009")).toEqual({ outcome: "not_found" });
    expect((await live()).filter((h) => h.included)).toHaveLength(2);
  });

  it.each(["booked", "scoped", "reported", "closed", "aborted"])("changes nothing when the engagement is %s", async (state) => {
    await q("update engagements set state = $2 where id = $1", [ENGAGEMENT, state]);
    expect(await takeOut()).toEqual({ outcome: "not_running", state });
    expect((await live())[0]).toMatchObject({ host: "a.test", included: true });
  });

  it("can't mark a system as taken out and still in scope", async () => {
    await expect(q("update engagement_scope_hosts set taken_out_at = now() where host = 'b.test'")).rejects.toThrow(/taken_out_check/);
  });

  it.each(["anon", "authenticated"] as const)("can't be called by %s", async (role) => {
    const actor: Actor = role === "anon" ? { role } : { role, uid: OWNER };
    const r = await asActor(db, actor, (c) => attempt(c, TAKE_OUT, [ENGAGEMENT, "a.test", null, OWNER]));
    expect(r.code).toBe("42501");
  });
});
