// @vitest-environment node
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, createTestDb, readMigration, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-0000-0000-000000000001";
const ADMIN = "aaaaaaaa-0000-0000-0000-000000000003";
const ENGAGEMENT = "e1000000-0000-0000-0000-000000000001";

describe.skipIf(!DB_TESTS_ENABLED)("ruling out a finding (migration 213, real Postgres)", () => {
  let db: TestDb;
  const q = async (sql: string, args: unknown[] = []) => (await db.pool.query(sql, args)).rows;
  const add = async (check: string, severity = "high") =>
    (await q("insert into engagement_findings (engagement_id, owner, source, host, check_id, severity, title, evidence) values ($1, $2, 'scan', 'a.example', $3, $4, 'T', 'Seen') returning id", [ENGAGEMENT, OWNER, check, severity]))[0].id as string;
  const RULE_OUT = "update engagement_findings set status = 'ruled_out', rule_out_reason = 'false_alarm', rule_out_note = 'Checked by hand', rule_out_by = $2, rule_out_at = now() where id = $1";

  beforeAll(async () => {
    db = await createTestDb();
    await q("insert into auth.users (id, email) values ($1, 'owner@example.test'), ($2, 'admin@example.test')", [OWNER, ADMIN]);
    await q("insert into engagements (id, owner, reference, created_by) values ($1, $2, 'one', $3)", [ENGAGEMENT, OWNER, ADMIN]);
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("needs a reason we know, and a date", async () => {
    const id = await add("a");
    await expect(q("update engagement_findings set status = 'ruled_out', rule_out_at = now() where id = $1", [id])).rejects.toThrow(/rule_out_check/);
    await expect(q("update engagement_findings set status = 'ruled_out', rule_out_reason = 'bored', rule_out_at = now() where id = $1", [id])).rejects.toThrow(/rule_out_check/);
    await expect(q("update engagement_findings set status = 'ruled_out', rule_out_reason = 'false_alarm' where id = $1", [id])).rejects.toThrow(/rule_out_check/);
    await q(RULE_OUT, [id, ADMIN]);
  });

  it("isn't recorded as shown to the customer until it is confirmed", async () => {
    const id = await add("b");
    const shown = async () => (await q("select evidence_shown_sha256 is not null as shown, evidence_changed_at as changed from engagement_findings where id = $1", [id]))[0];
    await q(RULE_OUT, [id, ADMIN]);
    expect(await shown()).toEqual({ shown: false, changed: null });
    await q("update engagement_findings set status = 'draft', evidence = 'Seen again' where id = $1", [id]);
    expect(await shown()).toEqual({ shown: false, changed: null });
    await q("update engagement_findings set status = 'confirmed' where id = $1", [id]);
    expect(await shown()).toEqual({ shown: true, changed: null });
  });

  it("remembers the worst a finding has been marked", async () => {
    const id = await add("c", "medium");
    const worst = async () => (await q("select worst_severity from engagement_findings where id = $1", [id]))[0].worst_severity;
    expect(await worst()).toBe("medium");
    await q("update engagement_findings set severity = 'critical' where id = $1", [id]);
    await q("update engagement_findings set severity = 'low', worst_severity = 'low' where id = $1", [id]);
    expect(await worst()).toBe("critical");
  });

  it("keeps the decision when the person who made it is deleted", async () => {
    const id = await add("d");
    const other = "aaaaaaaa-0000-0000-0000-000000000009";
    await q("insert into auth.users (id, email) values ($1, 'left@example.test')", [other]);
    await q(RULE_OUT, [id, other]);
    await q("delete from auth.users where id = $1", [other]);
    expect(await q("select status, rule_out_reason, rule_out_by from engagement_findings where id = $1", [id])).toEqual([{ status: "ruled_out", rule_out_reason: "false_alarm", rule_out_by: null }]);
  });

  it("is hidden from the customer's own sign-in, and can be run again", async () => {
    expect((await asActor(db, { role: "authenticated", uid: OWNER }, (c) => c.query("select rule_out_note from engagement_findings"))).rowCount).toBe(0);
    const before = await q("select id, status, worst_severity from engagement_findings order by id");
    await q(readMigration("213_rule_out_findings.sql"));
    expect(await q("select id, status, worst_severity from engagement_findings order by id")).toEqual(before);
  });
});
