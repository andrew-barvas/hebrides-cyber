// @vitest-environment node
// Threat Watch phase 7b against real Postgres (migration 103):
//   - a "not affected" statement is stored with one of the five reasons and a
//     note, and an approved one has no end date, where an accepted risk must;
//   - not_affected is a status an exposure can hold, with the statement on it;
//   - a ticket made for an exposure goes when the exposure does;
//   - a scheduled Threat Watch report outlives its view and its maker's login,
//     each set null rather than blocking the delete;
//   - the internal all-clients report is a kind of its own.
// The library's writes are mirrored here column for column (riskAcceptance.ts,
// threatTickets.ts, threatReportSchedule.ts); the unit tests use a fake that
// can't enforce a check.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";

const A = "aaaaaaaa-0000-4000-8000-0000000007a1";
const M = "cccccccc-0000-4000-8000-0000000007c3";
const THREAT = "dddddddd-0000-4000-8000-0000000007d4";

describe.skipIf(!DB_TESTS_ENABLED)("Threat Watch statements, tickets and scheduled reports (real Postgres)", () => {
  let db: TestDb;
  let exposure = "";
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  // Each statement on its own, so a refused one rolls back by itself.
  const tryQ = async (sql: string, p: unknown[] = []) => {
    try {
      await q(sql, p);
      return { ok: true };
    } catch {
      return { ok: false };
    }
  };

  beforeAll(async () => {
    db = await createTestDb();
    for (const [id, email] of [[A, "a@na.test"], [M, "m@na.test"]]) await q("insert into auth.users (id, email) values ($1, $2)", [id, email]);
    await q("insert into teams (id, name, owner_id) values ('eeeeeeee-0000-4000-8000-0000000007e5', 'A team', $1)", [A]);
    await q("insert into team_members (team_id, user_id, role) values ('eeeeeeee-0000-4000-8000-0000000007e5', $1, 'admin')", [M]);
    await q("insert into threats (id, slug, name, status, current_version, published_at) values ($1, 'big-bug', 'Big bug', 'published', 1, now())", [THREAT]);
    const asset = await q("insert into threat_assets (owner, kind, asset_key, label) values ($1, 'web_host', 'a.test', 'a.test') returning id", [A]);
    const ex = await q(
      "insert into threat_exposures (owner, threat_id, asset_id, verdict, confidence, reason, evidence_hash, catalogue_version, status) values ($1, $2, $3, 'exposed', 'high', 'version_in_range', 'h', 1, 'risk_requested') returning id",
      [A, THREAT, asset.rows[0].id],
    );
    exposure = ex.rows[0].id;
  }, 60_000);

  afterAll(async () => {
    await db?.drop();
  });

  const STATEMENT = `insert into threat_risk_acceptances (owner, exposure_id, kind, vex_justification, vex_detail, requester, reason, requested_at, requested_until)
                     values ($1, $2, $3, $4, $5, $1, $5, now(), now()) returning id`;

  it("a statement needs one of the five reasons and a note; an accepted risk has neither", async () => {
    expect((await tryQ(STATEMENT, [A, exposure, "not_affected", "made_up", "Not installed on this host."])).ok).toBe(false);
    expect((await tryQ(STATEMENT, [A, exposure, "not_affected", "component_not_present", null])).ok).toBe(false);
    expect((await tryQ(STATEMENT, [A, exposure, "accept_risk", "component_not_present", "Not installed on this host."])).ok).toBe(false);
    expect((await tryQ(STATEMENT, [A, exposure, "not_affected", "component_not_present", "x".repeat(1001)])).ok).toBe(false);
  });

  it("an approved statement has no end date; an approved accepted risk still needs one", async () => {
    const made = await q(STATEMENT, [A, exposure, "not_affected", "component_not_present", "Not installed on this host."]);
    const approve = "update threat_risk_acceptances set decision = 'approved', approver = $2, decided_at = now(), self_approved = false, expires_at = null where id = $1";
    expect((await tryQ(approve, [made.rows[0].id, M])).ok).toBe(true);
    const risk = await q("insert into threat_risk_acceptances (owner, exposure_id, kind, requester, reason, requested_until) values ($1, $2, 'accept_risk', $1, 'Waiting on the vendor', now() + interval '30 days') returning id", [A, exposure]);
    expect((await tryQ(approve, [risk.rows[0].id, M])).ok).toBe(false);
  });

  it("an exposure can be not affected, carrying the statement", async () => {
    const set = "update threat_exposures set status = $2, vex_justification = $3, vex_detail = $4 where id = $1";
    expect((await tryQ(set, [exposure, "not_affected", "component_not_present", "Not installed on this host."])).ok).toBe(true);
    expect((await tryQ(set, [exposure, "not_affected", "made_up", "x"])).ok).toBe(false);
    expect((await tryQ(set, [exposure, "fixed_by_magic", null, null])).ok).toBe(false);
  });

  it("a ticket made for an exposure goes with it", async () => {
    const asset = await q("insert into threat_assets (owner, kind, asset_key, label) values ($1, 'web_host', 'b.test', 'b.test') returning id", [A]);
    const ex = await q(
      "insert into threat_exposures (owner, threat_id, asset_id, verdict, confidence, reason, evidence_hash, catalogue_version, status) values ($1, $2, $3, 'exposed', 'high', 'version_in_range', 'h', 1, 'open') returning id",
      [A, THREAT, asset.rows[0].id],
    );
    await q("insert into ticket_links (owner, provider, target_host, check_id, issue_key, issue_url, exposure_id) values ($1, 'jira', 'b.test', 'threat_watch.big-bug', 'SEC-1', 'https://jira.example.test/SEC-1', $2)", [A, ex.rows[0].id]);
    await q("update ticket_links set resolved_seen_at = now() where exposure_id = $1", [ex.rows[0].id]);
    await q("delete from threat_exposures where id = $1", [ex.rows[0].id]);
    expect((await q("select 1 from ticket_links where check_id = 'threat_watch.big-bug'")).rowCount).toBe(0);
  });

  it("a scheduled report outlives its view and its maker's login, waiting for a new view", async () => {
    const view = await q("insert into saved_views (owner, created_by, scope, name, shared, sort) values ($1, $2, 'threat_exposures', 'Production', false, 'priority') returning id", [A, M]);
    await q(
      "insert into scheduled_reports (owner, kind, created_by, threat_view_id, sections, format, frequency, recipients, enabled, target_url, next_due) values ($1, 'threat_watch', $2, $3, '[\"headline\"]', 'pdf', 'weekly', '{a@na.test}', true, null, null)",
      [A, M, view.rows[0].id],
    );
    await q("delete from auth.users where id = $1", [M]);
    expect((await q("select created_by, threat_view_id is not null as has_view from scheduled_reports where kind = 'threat_watch'")).rows).toEqual([{ created_by: null, has_view: true }]);
    await q("delete from saved_views where id = $1", [view.rows[0].id]);
    expect((await q("select owner, threat_view_id from scheduled_reports where kind = 'threat_watch'")).rows).toEqual([{ owner: A, threat_view_id: null }]);
  });

  it("the internal all-clients report has its own kind", async () => {
    const add = "insert into scheduled_reports (owner, kind, created_by, format, frequency, recipients) values ($1, $2, $1, 'pdf', 'weekly', '{a@na.test}')";
    expect((await tryQ(add, [A, "threat_portfolio"])).ok).toBe(true);
    expect((await tryQ(add, [A, "everything"])).ok).toBe(false);
  });
});
