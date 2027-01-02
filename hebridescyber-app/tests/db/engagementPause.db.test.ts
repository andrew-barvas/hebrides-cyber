// @vitest-environment node
// Migrations 196 to 199 on real Postgres: what each new column accepts, and that an
// account can't lift a pause by writing to its own engagement.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-0000-0000-000000000001";
const ID = "e1000000-0000-0000-0000-000000000001";

describe.skipIf(!DB_TESTS_ENABLED)("pauses, CVE links and notes (real Postgres)", () => {
  let db: TestDb;
  const fails = (sql: string, values: unknown[] = []) => expect(db.pool.query(sql, values)).rejects.toThrow();
  const set = (sql: string) => `update engagements set ${sql} where id = '${ID}'`;

  beforeAll(async () => {
    db = await createTestDb();
    await db.pool.query("insert into auth.users (id, email) values ($1, 'owner@example.test')", [OWNER]);
    await db.pool.query("insert into engagements (id, owner, reference, created_by, state) values ($1, $2, 'one', $2, 'in_window')", [ID, OWNER]);
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("keeps a reason only with its pause, and only a short one", async () => {
    await fails(set("customer_pause_reason = 'x'"));
    await fails(set("team_pause_reason = 'x'"));
    await fails(set("team_paused_at = now(), team_pause_reason = repeat('x', 501)"));
    await db.pool.query(set("team_paused_at = now(), team_pause_reason = 'x'"));
    await db.pool.query(set("customer_paused_at = now()"));
  });

  it("lets the account read its pauses, but not lift one", async () => {
    await asActor(db, { role: "authenticated", uid: OWNER }, async (c) => {
      const read = await c.query("select customer_paused_at, team_paused_at, team_pause_reason from engagements");
      expect(read.rows).toHaveLength(1);
      expect(read.rows[0].team_pause_reason).toBe("x");
      // Refused, or no row it may change: either way nothing is written.
      const lifted = await attempt(c, set("team_paused_at = null, team_pause_reason = null"));
      expect(lifted.ok ? lifted.rowCount : 0).toBe(0);
    });
  });

  it("takes only well-formed CVE ids on a finding, and at most twenty", async () => {
    const finding = (cves: string[]) => db.pool.query("insert into engagement_findings (engagement_id, owner, source, host, check_id, severity, title, evidence, cve_ids) values ($1, $2, 'manual', 'a.test', 'manual:' || gen_random_uuid(), 'high', 'T', 'E', $3)", [ID, OWNER, cves]);
    await finding([]);
    await finding(["CVE-2026-1234", "CVE-2025-123456"]);
    for (const bad of [["cve-2026-1234"], ["CVE-2026-1234 CVE-x"], ["CVE-2026-1"], Array(21).fill("CVE-2026-1234")]) await expect(finding(bad)).rejects.toThrow();
    await fails("update engagement_findings set cve_ids = array[null]::text[]");
  });

  it("has somewhere to keep who was told about a threat's dates", async () => {
    const { rows } = await db.pool.query("select column_name from information_schema.columns where table_name = 'threat_exposures' and column_name like '%told_for'");
    expect(rows.map((r) => r.column_name).sort()).toEqual(["acceptance_told_for", "due_soon_told_for", "overdue_told_for"]);
  });

  it("accepts the new alerts, and nothing made up", async () => {
    const alert = (event: string) => db.pool.query("insert into engagement_alerts (engagement_id, owner, event, subject, sent_to) values ($1, $2, $3, '', '{}')", [ID, OWNER, event]);
    for (const event of ["paused", "restarted", "stopped", "testing_started", "authorise_systems", "starting_soon", "testing_ending", "retest_planned", "retest_ending", "retest_available"]) await alert(event);
    await expect(alert("made_up")).rejects.toThrow();
    // What keeps a reminder from going out twice.
    await expect(alert("starting_soon")).rejects.toThrow(/duplicate/);
  });
});
