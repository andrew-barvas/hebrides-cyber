// @vitest-environment node
// What the triggers in migrations 121, 122, 125 and 176 keep true whoever writes the row.
import { createHash } from "node:crypto";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-0000-0000-000000000001";
const ENGAGEMENT = "e1000000-0000-0000-0000-000000000118";
const sha = (s: string) => createHash("sha256").update(s, "utf8").digest("hex");

describe.skipIf(!DB_TESTS_ENABLED)("evidence and host decisions (migrations 121 and 122, real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);

  beforeAll(async () => {
    db = await createTestDb();
    await q("insert into auth.users (id, email) values ($1, 'owner@example.test')", [OWNER]);
  });
  afterAll(async () => {
    await db?.drop();
  });
  beforeEach(async () => {
    await q("delete from engagements");
    await q("delete from asset_inventory");
    await q("insert into engagements (id, owner, reference, created_by) values ($1, $2, 'one', $2)", [ENGAGEMENT, OWNER]);
  });

  describe("report versions", () => {
    beforeEach(async () => {
      const { rows } = await q("insert into engagement_reports (engagement_id, owner) values ($1, $2) returning id", [ENGAGEMENT, OWNER]);
      await q("insert into engagement_report_versions (report_id, engagement_id, owner, version, content, sha256, published_at) values ($1, $2, $3, 1, '{}', $4, now())", [rows[0].id, ENGAGEMENT, OWNER, sha("{}")]);
    });

    it.each(["content = '{ }'", "version = 2", "sha256 = repeat('a', 64)", "published_at = now() + interval '1 day'", "content = null", "content_deleted_at = now()"])("refuses %s", async (change) => {
      await expect(q(`update engagement_report_versions set ${change}`)).rejects.toThrow();
    });

    it("lets the content go on its date, keeping the fingerprint, and never come back", async () => {
      await q("update engagement_report_versions set content = null, content_deleted_at = now()");
      expect((await q("select sha256 from engagement_report_versions")).rows[0].sha256).toBe(sha("{}"));
      await expect(q("update engagement_report_versions set content = '{}', content_deleted_at = null")).rejects.toThrow();
    });
  });

  describe("deleting a report version", () => {
    beforeEach(async () => {
      const { rows } = await q("insert into engagement_reports (engagement_id, owner) values ($1, $2) returning id", [ENGAGEMENT, OWNER]);
      await q("insert into engagement_report_versions (report_id, engagement_id, owner, version, content, sha256, published_at) values ($1, $2, $3, 1, '{}', $4, now())", [rows[0].id, ENGAGEMENT, OWNER, sha("{}")]);
    });

    it.each(["engagement_report_versions", "engagement_reports"])("is refused from %s, whoever asks", async (table) => {
      await expect(q(`delete from ${table}`)).rejects.toThrow(/a published report version cannot be deleted/);
      expect(await asActor(db, { role: "service_role" }, (c) => attempt(c, `delete from ${table}`))).toMatchObject({ ok: false });
      expect((await q("select 1 from engagement_report_versions")).rowCount).toBe(1);
    });

    it("happens when its engagement is erased", async () => {
      await q("delete from engagements where id = $1", [ENGAGEMENT]);
      expect((await q("select 1 from engagement_report_versions")).rowCount).toBe(0);
    });
  });

  describe("kept Lookout reports", () => {
    beforeEach(async () => {
      await q("delete from lookout_reports");
      const { rows } = await q("insert into lookout_reports (customer, period_start, period_end) values ($1, current_date - 30, current_date) returning id", [OWNER]);
      await q("insert into lookout_report_versions (report_id, customer, version, content, sha256, published_at) values ($1, $2, 1, '{}', $3, now())", [rows[0].id, OWNER, sha("{}")]);
    });

    it.each(["content = '{ }'", "version = 2", "sha256 = repeat('a', 64)", "content = null"])("refuses %s", async (change) => {
      await expect(q(`update lookout_report_versions set ${change}`)).rejects.toThrow();
    });

    it("goes with the report", async () => {
      await q("delete from lookout_reports");
      expect((await q("select 1 from lookout_report_versions")).rowCount).toBe(0);
    });
  });

  describe("evidence fingerprints", () => {
    const add = (status: string) =>
      q("insert into engagement_findings (engagement_id, owner, source, host, check_id, severity, title, evidence, status) values ($1, $2, 'manual', 'a.example', 'manual:1', 'high', 'T', 'Caf\u00e9', $3)", [ENGAGEMENT, OWNER, status]);
    const row = async () => (await q("select evidence_sha256 now, evidence_shown_sha256 shown, evidence_changed_at changed from engagement_findings")).rows[0];

    it("follows a draft freely, then shows any edit after the customer first saw it", async () => {
      await add("draft");
      expect(await row()).toEqual({ now: sha("Caf\u00e9"), shown: null, changed: null });
      await q("update engagement_findings set evidence = 'two'");
      await q("update engagement_findings set status = 'confirmed'");
      expect(await row()).toEqual({ now: sha("two"), shown: sha("two"), changed: null });
      await q("update engagement_findings set title = 'New title'");
      expect((await row()).changed).toBeNull();
      await q("update engagement_findings set evidence = 'three'");
      expect(await row()).toEqual({ now: sha("three"), shown: sha("two"), changed: expect.any(Date) });
    });

    it("can't be talked out of it by the same update", async () => {
      await add("confirmed");
      await q("update engagement_findings set evidence = 'x', evidence_shown_sha256 = $1, evidence_changed_at = null, evidence_sha256 = $1", [sha("forged")]);
      expect(await row()).toEqual({ now: sha("x"), shown: sha("Caf\u00e9"), changed: expect.any(Date) });
    });

    it("keeps the fingerprint when the evidence is deleted on its date", async () => {
      await add("confirmed");
      await q("update engagement_findings set evidence = '', evidence_deleted_at = now()");
      expect(await row()).toEqual({ now: sha("Caf\u00e9"), shown: sha("Caf\u00e9"), changed: null });
    });
  });

  describe("host decisions", () => {
    const state = async (host: string) => (await q("select review_state from asset_inventory where hostname = $1", [host])).rows[0].review_state;
    const add = (host: string, kind: string) => q("insert into asset_inventory (owner, hostname, kind, target_url) values ($1, $2, $3, 'https://a.example')", [OWNER, host, kind]);

    it("asks about a found host, and accepts one the customer scans", async () => {
      await add("new.a.example", "subdomain");
      await add("a.example", "domain");
      expect([await state("new.a.example"), await state("a.example")]).toEqual(["candidate", "accepted"]);
      await q("update asset_inventory set review_state = 'rejected' where hostname = 'new.a.example'");
      await q("update asset_inventory set last_seen_at = now()");
      expect(await state("new.a.example")).toBe("rejected");
      await q("update asset_inventory set kind = 'domain' where hostname = 'new.a.example'");
      expect(await state("new.a.example")).toBe("accepted");
      await expect(q("update asset_inventory set review_state = 'maybe'")).rejects.toThrow();
    });
  });
});
