// @vitest-environment node
// Migration 176: editing an engagement and approving it take turns, everyone who
// edited a report is remembered, and an account can't read our staff's columns.
import type { PoolClient } from "pg";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type Actor, type TestDb } from "./harness";

const OWNER = "aaaaaaaa-0000-0000-0000-000000000165";
const ANN = "bbbbbbbb-0000-0000-0000-000000000165";
const BOB = "cccccccc-0000-0000-0000-000000000165";
const CAT = "dddddddd-0000-0000-0000-000000000165";
const ENGAGEMENT = "e1000000-0000-0000-0000-000000000165";
const NONE = "e9000000-0000-0000-0000-000000000165";

const SCOPE = "select change_engagement_scope($1, $2, $3, $4) as r";
const CONTACTS = "select replace_engagement_contacts($1, $2, $3) as r";
const WINDOWS = "select replace_engagement_windows($1, $2, $3) as r";
const HOST = JSON.stringify([{ host: "a.test", included: true, trust_group: null, asset_id: null }]);
const CONTACT = JSON.stringify([{ kind: "emergency", name: "On call", role: null, email: null, phone: "+44 1" }]);
const slot = (day: string) => JSON.stringify([{ starts_at: `${day}T09:00:00Z`, ends_at: `${day}T17:00:00Z` }]);

describe.skipIf(!DB_TESTS_ENABLED)("engagement edits (migration 176, real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
  const row = async () => (await q("select state, details_version, details_changed_by, details_editors, coverage_editors from engagements where id = $1", [ENGAGEMENT])).rows[0];
  const scope = (by: string, remove: string[], add = "[]", id = ENGAGEMENT) => q(SCOPE, [id, by, remove, add]).then((r) => r.rows[0].r);
  const contacts = (by: string, list = CONTACT) => q(CONTACTS, [ENGAGEMENT, by, list]).then((r) => r.rows[0].r);
  const windows = (by: string, list: string) => q(WINDOWS, [ENGAGEMENT, by, list]).then((r) => r.rows[0].r);

  beforeAll(async () => {
    db = await createTestDb();
    for (const [id, name] of [[OWNER, "owner"], [ANN, "ann"], [BOB, "bob"], [CAT, "cat"]]) await q("insert into auth.users (id, email) values ($1, $2)", [id, `${name}@example.test`]);
  });
  afterAll(async () => {
    await db?.drop();
  });
  beforeEach(async () => {
    await q("delete from engagements");
    await q("insert into engagements (id, owner, reference, created_by, window_start, window_end) values ($1, $2, 'one', $3, '2026-11-01', '2026-11-30')", [ENGAGEMENT, OWNER, ANN]);
  });

  describe("each edit", () => {
    it("raises the version and names everyone who made one, once", async () => {
      expect(await scope(BOB, [], HOST)).toEqual({ outcome: "ok", removed: [] });
      expect(await contacts(CAT)).toMatchObject({ outcome: "ok", rows: [{ kind: "emergency", name: "On call", phone: "+44 1" }] });
      expect(await windows(BOB, slot("2026-11-02"))).toMatchObject({ outcome: "ok", rows: [{ id: expect.any(String) }] });
      expect(await row()).toMatchObject({ details_version: 3, details_changed_by: BOB, details_editors: [BOB, CAT] });
    });

    it("replaces a host's row, keeping the old one marked removed, and says what it removed", async () => {
      await scope(BOB, [], HOST);
      await scope(BOB, [], HOST.replace("true", "false"));
      expect((await q("select included, removed_at is null as active, added_by from engagement_scope_hosts order by added_at, included desc")).rows).toEqual([
        { included: true, active: false, added_by: BOB },
        { included: false, active: true, added_by: BOB },
      ]);
      expect(await scope(BOB, ["a.test", "gone.test"])).toEqual({ outcome: "ok", removed: ["a.test"] });
    });

    it("replaces the whole list of contacts or times, and an empty list clears it", async () => {
      await contacts(BOB);
      await contacts(BOB, "[]");
      await windows(BOB, slot("2026-11-02"));
      expect(await windows(BOB, "[]")).toEqual({ outcome: "ok", rows: [] });
      for (const table of ["engagement_contacts", "engagement_testing_windows"]) expect((await q(`select count(*)::int n, count(removed_at)::int removed from ${table}`)).rows[0], table).toEqual({ n: 1, removed: 1 });
    });

    it("changes nothing once the engagement is authorised, or when it isn't there", async () => {
      await scope(BOB, [], HOST);
      for (const state of ["authorised", "in_window", "reported", "closed", "aborted"]) {
        await q("update engagements set state = $2 where id = $1", [ENGAGEMENT, state]);
        for (const result of [await scope(CAT, ["a.test"]), await contacts(CAT), await windows(CAT, slot("2026-11-02"))]) expect(result, state).toEqual({ outcome: "conflict" });
      }
      expect(await row()).toMatchObject({ details_version: 1, details_editors: [BOB] });
      expect((await q("select 1 from engagement_scope_hosts where removed_at is null")).rowCount).toBe(1);
      expect(await scope(BOB, [], HOST, NONE)).toEqual({ outcome: "not_found" });
    });

    it("is all or nothing", async () => {
      await contacts(BOB);
      await expect(contacts(CAT, JSON.stringify([{ kind: "emergency", name: "No way to reach them" }]))).rejects.toThrow();
      expect(await row()).toMatchObject({ details_version: 1, details_editors: [BOB] });
      expect((await q("select name from engagement_contacts where removed_at is null")).rows).toEqual([{ name: "On call" }]);
    });

    it("refuses testing times that don't fit the window as it is now", async () => {
      await q("update engagements set window_end = '2026-11-10' where id = $1", [ENGAGEMENT]);
      expect(await windows(BOB, slot("2026-11-20"))).toEqual({ outcome: "conflict" });
      await q("update engagements set window_end = null where id = $1", [ENGAGEMENT]);
      expect(await windows(BOB, slot("2026-11-02"))).toEqual({ outcome: "conflict" });
      expect((await row()).details_version).toBe(0);
    });
  });

  describe("an edit and an approval at the same time", () => {
    // What the API's approval does: from this state, and only to the version that was read.
    const APPROVE = "update engagements set state = 'authorised', approved_version = $2 where id = $1 and state = 'booked' and details_version = $2";
    /** Runs `first`, starts `second` while it is still open, then lets the first finish. */
    async function race(first: (c: PoolClient) => Promise<unknown>, second: (c: PoolClient) => Promise<unknown>) {
      const [a, b] = [await db.pool.connect(), await db.pool.connect()];
      try {
        await a.query("begin");
        const one = await first(a);
        let settled = false;
        const waiting = second(b).finally(() => (settled = true));
        await new Promise((r) => setTimeout(r, 300));
        expect(settled, "the second waits for the first").toBe(false);
        await a.query("commit");
        return [one, await waiting];
      } finally {
        a.release();
        b.release();
      }
    }
    const edit = (c: PoolClient) => c.query(SCOPE, [ENGAGEMENT, BOB, [], HOST]).then((r) => r.rows[0].r.outcome);
    const approve = (c: PoolClient) => c.query(APPROVE, [ENGAGEMENT, 0]).then((r) => r.rowCount);

    it("the edit loses when the approval came first", async () => {
      expect(await race(approve, edit)).toEqual([1, "conflict"]);
      expect((await q("select 1 from engagement_scope_hosts")).rowCount).toBe(0);
    });

    it("the approval loses when the edit came first", async () => {
      expect(await race(edit, approve)).toEqual(["ok", 0]);
      expect(await row()).toMatchObject({ state: "booked", details_version: 1 });
    });
  });

  describe("everyone who has changed a report", () => {
    const report = async (status = "draft") => (await q("insert into engagement_reports (engagement_id, owner, created_by, last_edited_by, status) values ($1, $2, $3, $3, $4) returning id", [ENGAGEMENT, OWNER, ANN, status])).rows[0].id as string;
    const editors = async () => (await q("select editors from engagement_reports")).rows[0].editors;
    const area = (by: string, status = "done", note = "") =>
      q("insert into engagement_coverage (engagement_id, area, status, note, updated_by) values ($1, 'ATHN', $2, $3, $4) on conflict (engagement_id, area) do update set status = excluded.status, note = excluded.note, updated_by = excluded.updated_by", [ENGAGEMENT, status, note, by]);

    it("is kept through later edits, and starts again when it is published", async () => {
      const id = await report();
      for (const by of [BOB, ANN]) await q("update engagement_reports set last_edited_by = $2 where id = $1", [id, by]);
      expect(await editors()).toEqual([ANN, BOB]);
      await q("update engagement_reports set status = 'published', published_at = now() where id = $1", [id]);
      expect(await editors()).toEqual([]);
      await q("update engagement_reports set status = 'draft' where id = $1", [id]);
      await q("update engagement_reports set last_edited_by = $2 where id = $1", [id, CAT]);
      expect(await editors()).toEqual(expect.arrayContaining([CAT]));
    });

    it("counts whoever recorded a test area, before or after the report was drafted", async () => {
      await area(BOB);
      await report();
      expect(await editors()).toEqual([BOB, ANN]);
      const before = (await q("select updated_at from engagement_reports")).rows[0].updated_at as Date;
      await area(CAT, "in_progress");
      expect(await editors()).toEqual([BOB, ANN, CAT]);
      // So whoever has the report open must read it again.
      expect((await q("select updated_at from engagement_reports")).rows[0].updated_at.getTime()).toBeGreaterThan(before.getTime());
      await q("select set_coverage_lists($1, '{web,api}', $2)", [ENGAGEMENT, OWNER]);
      expect(await editors()).toEqual([BOB, ANN, CAT, OWNER]);
      expect((await q("select coverage_lists from engagements")).rows[0].coverage_lists).toEqual(["web", "api"]);
    });

    it("doesn't count saving an area exactly as it was", async () => {
      await area(BOB);
      await report();
      await area(CAT);
      expect(await editors()).toEqual([BOB, ANN]);
    });

    it("counts whoever gave a test its result, but not a private note, and refuses once it is published", async () => {
      const test = (by: string, status: string, note = "") =>
        q("insert into engagement_checklist (engagement_id, test_id, status, note, updated_by) values ($1, 'WSTG-ATHN-01', $2, $3, $4) on conflict (engagement_id, test_id) do update set status = excluded.status, note = excluded.note, updated_by = excluded.updated_by", [ENGAGEMENT, status, note, by]);
      const id = await report();
      await test(BOB, "passed");
      expect(await editors()).toEqual([ANN, BOB]);
      await test(CAT, "passed", "for us");
      expect(await editors()).toEqual([ANN, BOB]);
      await q("update engagement_reports set status = 'published', published_at = now() where id = $1", [id]);
      await expect(test(CAT, "finding")).rejects.toMatchObject({ code: "55000" });
      // Clearing the notes on the evidence's deletion date still works.
      await q("update engagement_checklist set note = '' where engagement_id = $1", [ENGAGEMENT]);
    });

    it("counts whoever added a screenshot, refuses one once it is published, and still deletes them on their date", async () => {
      const finding = (await q("insert into engagement_findings (engagement_id, owner, source, host, check_id, severity, title, created_by) values ($1, $2, 'manual', 'a.test', 'manual:1', 'high', 'T', $3) returning id", [ENGAGEMENT, OWNER, ANN])).rows[0].id;
      const add = (by: string, key: string) =>
        q("insert into engagement_screenshots (engagement_id, finding_id, owner, caption, object_key, key_sealed, sha256, size_bytes, width, height, created_by) values ($1, $2, $3, 'c', $4, 'enc:v1:x', $5, 1, 1, 1, $6)", [ENGAGEMENT, finding, OWNER, key, "a".repeat(64), by]);
      await add(BOB, "one");
      const id = await report();
      expect(await editors()).toEqual([BOB, ANN]);
      await add(CAT, "two");
      expect(await editors()).toEqual([BOB, ANN, CAT]);
      await q("update engagement_reports set status = 'published', published_at = now() where id = $1", [id]);
      await expect(add(BOB, "three")).rejects.toMatchObject({ code: "55000" });
      expect((await q("update engagement_screenshots set deleted_at = now(), key_sealed = null, caption = ''")).rowCount).toBe(2);
    });

    it("refuses a change to the test areas once it is published or while it is being saved", async () => {
      await area(BOB, "in_progress");
      const id = await report();
      for (const change of ["save_started_at = now()", "save_started_at = null, status = 'published', published_at = now()"]) {
        await q(`update engagement_reports set ${change} where id = $1`, [id]);
        await expect(area(CAT)).rejects.toMatchObject({ code: "55000" });
        await expect(q("select set_coverage_lists($1, '{web}', $2)", [ENGAGEMENT, CAT])).rejects.toMatchObject({ code: "55000" });
      }
      expect((await q("select status, updated_by from engagement_coverage")).rows).toEqual([{ status: "in_progress", updated_by: BOB }]);
    });

    it("is kept for a Lookout report too", async () => {
      const { rows } = await q("insert into lookout_reports (customer, period_start, period_end, last_edited_by) values ($1, current_date - 30, current_date, $2) returning id", [OWNER, ANN]);
      await q("update lookout_reports set last_edited_by = $2 where id = $1", [rows[0].id, BOB]);
      expect((await q("select editors from lookout_reports")).rows).toEqual([{ editors: [ANN, BOB] }]);
      await q("delete from lookout_reports");
    });
  });

  describe("who can do what", () => {
    const owner: Actor = { role: "authenticated", uid: OWNER };
    const anon: Actor = { role: "anon" };

    it("only the server can call the functions", async () => {
      for (const [sql, params] of [
        ["select begin_engagement_edit($1, $2)", [ENGAGEMENT, OWNER]],
        [SCOPE, [ENGAGEMENT, OWNER, [], HOST]],
        [CONTACTS, [ENGAGEMENT, OWNER, CONTACT]],
        [WINDOWS, [ENGAGEMENT, OWNER, slot("2026-11-02")]],
        ["select note_coverage_editor($1, $2)", [ENGAGEMENT, OWNER]],
        ["select set_coverage_lists($1, '{web}', $2)", [ENGAGEMENT, OWNER]],
      ] as Array<[string, unknown[]]>) {
        for (const actor of [owner, anon]) expect(await asActor(db, actor, (c) => attempt(c, sql, params)), sql).toMatchObject({ ok: false, code: "42501" });
        expect(await asActor(db, { role: "service_role" }, (c) => attempt(c, sql, params)), sql).toMatchObject({ ok: true });
      }
    });

    it("an account reads its own engagement, but not our staff's ids or approvals", async () => {
      await scope(BOB, [], HOST);
      await contacts(BOB);
      await windows(BOB, slot("2026-11-02"));
      await q("insert into exploit_chains (owner, engagement_id, chain_set, chain_count, model_version, catalogue_version, computed_by) values ($1, $2, '{}', 0, 'exp-v1', 'pc-test', $3)", [OWNER, ENGAGEMENT, BOB]);
      const hidden: Record<string, string[]> = {
        engagements: ["created_by", "details_changed_by", "details_version", "details_editors", "approved_by", "approved_at", "approved_version", "coverage_editors"],
        engagement_scope_hosts: ["added_by"],
        engagement_contacts: ["added_by"],
        engagement_testing_windows: ["added_by"],
        exploit_chains: ["computed_by"],
      };
      for (const [table, columns] of Object.entries(hidden)) {
        expect(await asActor(db, owner, async (c) => (await c.query(`select id, owner from ${table}`)).rowCount), table).toBe(1);
        for (const column of [...columns, "*"]) expect(await asActor(db, owner, (c) => attempt(c, `select ${column} from ${table}`)), `${table}.${column}`).toMatchObject({ ok: false, code: "42501" });
      }
    });
  });
});
