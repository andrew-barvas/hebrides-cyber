// @vitest-environment node
import { readFileSync } from "node:fs";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type Actor, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-0000-0000-000000000001";
const OTHER_ENGAGEMENT = "e2000000-0000-0000-0000-000000000002";
const ENGAGEMENT = "e1000000-0000-0000-0000-000000000001";
const ABORT = "select abort_engagement($1, $2) as result";

describe.skipIf(!DB_TESTS_ENABLED)("abort_engagement() (real Postgres)", () => {
  let db: TestDb;

  const authorisation = (host: string, engagementId: string | null) =>
    db.pool.query("insert into offensive_scan_authorizations (owner, target_host, authorized_by, scope, engagement_id) values ($1, $2, $1, 'test', $3)", [OWNER, host, engagementId]);
  const simulation = (status: string, engagementId = ENGAGEMENT) =>
    db.pool.query("insert into exploit_simulations (owner, engagement_id, requested_by, plan, status, model_version) values ($1, $2, $1, '{}', $3, 'exp-v1')", [OWNER, engagementId, status]);
  const abort = async (id = ENGAGEMENT, reason = "stop") => (await db.pool.query(ABORT, [id, reason])).rows[0].result;
  const revokedAt = async (host: string) => (await db.pool.query("select revoked_at from offensive_scan_authorizations where target_host = $1", [host])).rows[0].revoked_at;

  beforeAll(async () => {
    db = await createTestDb();
    await db.pool.query("insert into auth.users (id, email) values ($1, 'owner@example.test')", [OWNER]);
  });

  afterAll(async () => {
    await db?.drop();
  });

  beforeEach(async () => {
    await db.pool.query("delete from offensive_scan_authorizations");
    await db.pool.query("delete from engagements");
    await db.pool.query("insert into engagements (id, owner, reference, created_by, state) values ($1, $2, 'one', $2, 'in_window'), ($3, $2, 'two', $2, 'in_window')", [ENGAGEMENT, OWNER, OTHER_ENGAGEMENT]);
  });

  it("aborts, revokes every linked authorisation and withdraws open simulations", async () => {
    await authorisation("a.test", ENGAGEMENT);
    await authorisation("b.test", ENGAGEMENT);
    await simulation("planned");
    await simulation("accepted");
    await simulation("validation_scheduled");

    expect(await abort()).toEqual({ outcome: "aborted", from: "in_window", revoked_hosts: ["a.test", "b.test"], simulations_withdrawn: 3 });

    expect(await revokedAt("a.test")).not.toBeNull();
    expect(await revokedAt("b.test")).not.toBeNull();
    const { rows } = await db.pool.query("select state, aborted_at, abort_reason from engagements where id = $1", [ENGAGEMENT]);
    expect(rows[0]).toMatchObject({ state: "aborted", abort_reason: "stop" });
    expect(rows[0].aborted_at).not.toBeNull();
    const statuses = await db.pool.query("select distinct status from exploit_simulations where engagement_id = $1", [ENGAGEMENT]);
    expect(statuses.rows).toEqual([{ status: "withdrawn" }]);
  });

  it("cancels a retest that is waiting, and leaves a finished one alone", async () => {
    const retest = (status: string, engagementId = ENGAGEMENT) =>
      db.pool.query("insert into engagement_retests (engagement_id, owner, status, authorised_by_name, authorised_by_role, authorised_text, authorised_until) values ($1, $2, $3, 'A', 'B', 'C', now() + interval '30 days')", [engagementId, OWNER, status]);
    await retest("requested");
    await retest("done");
    await retest("requested", OTHER_ENGAGEMENT);
    await abort();
    const { rows } = await db.pool.query("select engagement_id, status from engagement_retests order by status");
    expect(rows).toEqual([
      { engagement_id: ENGAGEMENT, status: "cancelled" },
      { engagement_id: ENGAGEMENT, status: "done" },
      { engagement_id: OTHER_ENGAGEMENT, status: "requested" },
    ]);
  });

  it("records a retest with its report, once, and not after a stop", async () => {
    const REPORT = "b1000000-0000-0000-0000-000000000001";
    const ITEM = "c1000000-0000-0000-0000-000000000001";
    const RETEST = "d1000000-0000-0000-0000-000000000001";
    await db.pool.query("insert into engagement_reports (id, engagement_id, owner) values ($1, $2, $3)", [REPORT, ENGAGEMENT, OWNER]);
    await db.pool.query("insert into engagement_report_items (id, report_id, host, check_id, severity, title, priority) values ($1, $2, 'a.test', 'x', 'high', 'T', 1)", [ITEM, REPORT]);
    await db.pool.query("insert into engagement_retests (id, engagement_id, owner, authorised_by_name, authorised_by_role, authorised_text, authorised_until) values ($1, $2, $3, 'A', 'B', 'C', now() + interval '30 days')", [RETEST, ENGAGEMENT, OWNER]);
    await db.pool.query("insert into engagement_retest_items (retest_id, item_id) values ($1, $2)", [RETEST, ITEM]);
    const record = (from: string, results: object[]) => db.pool.query("select record_engagement_retest($1, $2, $3, $4, now(), '') as ok", [RETEST, from, JSON.stringify(results), OWNER]).then((r) => r.rows[0].ok);
    const status = async () => (await db.pool.query("select r.status, i.retest_status from engagement_retests r, engagement_report_items i where r.id = $1 and i.id = $2", [RETEST, ITEM])).rows[0];
    const fixed = [{ item_id: ITEM, result: "fixed", note: "Gone" }];

    // No result for the finding: nothing is kept.
    await expect(record("requested", [])).rejects.toMatchObject({ code: "23502" });
    expect(await status()).toEqual({ status: "requested", retest_status: "not_retested" });
    await abort();
    expect(await record("requested", fixed)).toBe(false);
    expect(await status()).toEqual({ status: "cancelled", retest_status: "not_retested" });
    await db.pool.query("update engagement_retests set status = 'requested' where id = $1", [RETEST]);
    expect(await record("requested", fixed)).toBe(true);
    expect(await status()).toEqual({ status: "done", retest_status: "fixed" });
  });

  it("keeps what an earlier retest saw when a later one couldn't look, and a date only inside the permission", async () => {
    const REPORT = "b1000000-0000-0000-0000-000000000002";
    const ITEM = "c1000000-0000-0000-0000-000000000002";
    const retest = (n: number) => `d1000000-0000-0000-0000-00000000001${n}`;
    await db.pool.query("insert into engagement_reports (id, engagement_id, owner) values ($1, $2, $3)", [REPORT, ENGAGEMENT, OWNER]);
    await db.pool.query("insert into engagement_report_items (id, report_id, host, check_id, severity, title, priority) values ($1, $2, 'a.test', 'x', 'high', 'T', 1)", [ITEM, REPORT]);
    const run = async (n: number, from: string, result: string, on: string) => {
      if (from === "requested") {
        await db.pool.query("insert into engagement_retests (id, engagement_id, owner, authorised_by_name, authorised_by_role, authorised_text, requested_at, authorised_until) values ($1, $2, $3, 'A', 'B', 'C', $4, $4::timestamptz + interval '30 days')", [retest(n), ENGAGEMENT, OWNER, on]);
        await db.pool.query("insert into engagement_retest_items (retest_id, item_id) values ($1, $2)", [retest(n), ITEM]);
      }
      await db.pool.query("select record_engagement_retest($1, $2, $3, $4, $5, '')", [retest(n), from, JSON.stringify([{ item_id: ITEM, result, note: "N" }]), OWNER, on]);
      const { rows } = await db.pool.query("select retest_status, to_char(retested_at at time zone 'utc', 'YYYY-MM-DD') as day from engagement_report_items where id = $1", [ITEM]);
      return rows[0];
    };
    expect(await run(1, "requested", "could_not_retest", "2026-12-01")).toEqual({ retest_status: "could_not_retest", day: "2026-12-01" });
    expect(await run(2, "requested", "partly_fixed", "2026-12-05")).toEqual({ retest_status: "partly_fixed", day: "2026-12-05" });
    expect(await run(3, "requested", "could_not_retest", "2026-12-09")).toEqual({ retest_status: "partly_fixed", day: "2026-12-05" });
    // A correction of the newest one still counts as its own answer.
    expect(await run(3, "done", "fixed", "2026-12-09")).toEqual({ retest_status: "fixed", day: "2026-12-09" });
    expect(await run(3, "done", "could_not_retest", "2026-12-09")).toEqual({ retest_status: "partly_fixed", day: "2026-12-05" });
    // For one recorded before 196, running it works out what stood before. Running it twice does no harm.
    await db.pool.query("update engagement_retest_items set prior_status = null, prior_at = null where retest_id = $1", [retest(3)]);
    for (let n = 0; n < 2; n++) await db.pool.query(readFileSync("sql/migrations/196_retest_results.sql", "utf8"));
    const { rows: prior } = await db.pool.query("select prior_status from engagement_retest_items where item_id = $1 order by retest_id", [ITEM]);
    expect(prior.map((p) => p.prior_status)).toEqual([null, null, "partly_fixed"]);
    // A result set by hand on the report is a real answer too.
    await db.pool.query("update engagement_report_items set retest_status = 'still_present', retested_at = '2026-12-10' where id = $1", [ITEM]);
    expect(await run(4, "requested", "could_not_retest", "2026-12-12")).toEqual({ retest_status: "still_present", day: "2026-12-10" });
    await expect(run(3, "done", "made_up", "2026-12-09")).rejects.toMatchObject({ code: "23514" });
    await db.pool.query("update engagement_retests set planned_for = authorised_until where id = $1", [retest(3)]);
    await expect(db.pool.query("update engagement_retests set planned_for = authorised_until + interval '1 hour' where id = $1", [retest(3)])).rejects.toMatchObject({ code: "23514" });
  });

  it("leaves other engagements' authorisations, and unlinked ones, alone", async () => {
    await authorisation("linked.test", ENGAGEMENT);
    await authorisation("other.test", OTHER_ENGAGEMENT);
    await authorisation("legacy.test", null);
    await simulation("planned", OTHER_ENGAGEMENT);

    await abort();

    expect(await revokedAt("linked.test")).not.toBeNull();
    expect(await revokedAt("other.test")).toBeNull();
    expect(await revokedAt("legacy.test")).toBeNull();
    const other = await db.pool.query("select status from exploit_simulations where engagement_id = $1", [OTHER_ENGAGEMENT]);
    expect(other.rows).toEqual([{ status: "planned" }]);
  });

  it("revokes anything linked since when run again, keeping the first reason", async () => {
    await abort(ENGAGEMENT, "first");
    await authorisation("late.test", ENGAGEMENT);

    expect(await abort(ENGAGEMENT, "second")).toEqual({ outcome: "already_aborted", from: "aborted", revoked_hosts: ["late.test"], simulations_withdrawn: 0 });
    const { rows } = await db.pool.query("select abort_reason from engagements where id = $1", [ENGAGEMENT]);
    expect(rows[0].abort_reason).toBe("first");
  });

  it("leaves a closed engagement alone and says so", async () => {
    await db.pool.query("update engagements set state = 'closed' where id = $1", [ENGAGEMENT]);
    await authorisation("closed.test", ENGAGEMENT);

    expect(await abort()).toEqual({ outcome: "closed" });
    expect(await revokedAt("closed.test")).toBeNull();
  });

  it("reports an engagement that doesn't exist", async () => {
    expect(await abort("e9000000-0000-0000-0000-000000000009")).toEqual({ outcome: "not_found" });
  });

  it("can be called by the service role, and by no client", async () => {
    const asRole = (actor: Actor) => asActor(db, actor, (c) => attempt(c, ABORT, [ENGAGEMENT, "x"]));
    expect((await asRole({ role: "anon" })).code).toBe("42501");
    expect((await asRole({ role: "authenticated", uid: OWNER })).code).toBe("42501");
    const { rows } = await db.pool.query("select state from engagements where id = $1", [ENGAGEMENT]);
    expect(rows[0].state).toBe("in_window");
    expect((await asRole({ role: "service_role" })).ok).toBe(true);
  });
});
