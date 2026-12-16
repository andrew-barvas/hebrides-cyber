import { describe, expect, it } from "vitest";
import { countExposures, decodeListCursor, encodeListCursor, loadExposureGroups, loadExposureList, toListedExposure } from "./exposureList";
import { EXPOSURE_SORTS } from "./filters";
import { memoryDb } from "./testDb";

const id = (n: number) => `${String(n).padStart(8, "0")}-0000-4000-8000-000000000000`;
const NOW = new Date("2026-12-16T12:00:00Z");
const scope = { ownerId: "o1", viewerId: "me", now: NOW };
const row = (n: number, over: Record<string, unknown> = {}) => ({
  id: id(n), sort_key: String(90 - n), threat_slug: "nemesiis", threat_name: "NemesIIS", threat_severity: "critical", threat_kev: true, threat_epss: "0.97",
  asset_id: "a1", asset_kind: "web_host", asset_label: "shop.example", register_asset_id: null, criticality: "high", environment: "production", tags: [{ id: "t1", name: "Finance" }], mitigated: false,
  verdict: "exposed", confidence: "high", reason: "version_in_range", evidence: null, status: "open", check_error: null, assignee: "u1", priority: 90 - n, priority_reason: "Critical severity", due_at: "2026-12-15T00:00:00Z",
  first_seen_at: "2026-12-01T00:00:00Z", last_checked_at: "2026-12-16T00:00:00Z", last_changed_at: "2026-12-01T00:00:00Z", ...over,
});
const asRow = (r: ReturnType<typeof row>) => toListedExposure(r as never, NOW);

describe("toListedExposure", () => {
  it("carries the threat, priority, deadline and asset details", () => {
    expect(asRow(row(1))).toMatchObject({
      threat: { slug: "nemesiis", kev: true, epss: 0.97 }, priority: { score: 89, reason: "Critical severity" }, workStatus: "open", workStatusLabel: "Open", assignee: "u1",
      dueAt: "2026-12-15T00:00:00Z", overdue: true, awaitingApproval: false, context: { criticality: "high", environment: "production", tags: [{ id: "t1", name: "Finance" }] },
    });
  });

  it("stops the clock only when closed or accepted, and never calls a mitigation a fix", () => {
    expect(asRow(row(1, { status: "open", mitigated: true }))).toMatchObject({ workStatus: "mitigated", overdue: true, status: "open" });
    expect(asRow(row(1, { status: "in_progress", mitigated: true })).workStatus).toBe("in_progress");
    expect(asRow(row(1, { status: "risk_requested" }))).toMatchObject({ workStatus: "open", awaitingApproval: true });
    expect(asRow(row(1, { status: "risk_accepted" }))).toMatchObject({ workStatus: "accepted_risk", dueAt: null, overdue: false });
    expect(asRow(row(1, { status: null, tags: null, threat_epss: null }))).toMatchObject({ workStatus: null, workStatusLabel: null, dueAt: null, threat: { epss: null }, context: { tags: [] } });
  });
});

describe("the list cursor", () => {
  it("round-trips for every sort, and only for the sort it was made for", () => {
    const keys = { priority: "87", due: "2026-12-15T00:00:00+00:00", first_seen: "2026-12-15T00:00:00.123456+00:00", asset: "Zoë's laptop" };
    for (const sort of EXPOSURE_SORTS) {
      const c = encodeListCursor(sort, { k: keys[sort], id: id(1) });
      expect(decodeListCursor(c, sort)).toEqual({ k: keys[sort], id: id(1) });
      for (const other of EXPOSURE_SORTS) if (other !== sort) expect(decodeListCursor(c, other)).toBeNull();
    }
    expect(decodeListCursor(encodeListCursor("due", { k: null, id: id(1) }), "due")).toEqual({ k: null, id: id(1) });
    expect(decodeListCursor(encodeListCursor("asset", { k: null, id: id(1) }), "asset")).toBeNull();
  });

  it.each(["", "!!", "bm90IGpzb24", Buffer.from('["priority","1; drop table",1]').toString("base64url"), Buffer.from("{}").toString("base64url")])("refuses %j", (raw) => {
    expect(decodeListCursor(raw, "priority")).toBeNull();
  });
  it("refuses a key SQL couldn't cast", () => {
    for (const [sort, k] of [["priority", "101"], ["priority", "abc"], ["due", "tomorrow"], ["first_seen", "2026-99-99T00:00:00Z"], ["asset", "x".repeat(201)]] as const) {
      expect(decodeListCursor(encodeListCursor(sort, { k, id: id(1) }), sort)).toBeNull();
    }
    expect(decodeListCursor(Buffer.from(JSON.stringify(["priority", 5, id(1)])).toString("base64url"), "priority")).toBeNull();
  });
});

describe("loadExposureList", () => {
  it("asks for one more than the page, and hands on the last row's place", async () => {
    const db = memoryDb();
    const asked: Array<Record<string, unknown>> = [];
    db.functions.threat_exposure_page = (args) => {
      asked.push(args);
      return [row(1), row(2), row(3)].slice(0, args.p_limit as number);
    };
    const page = await loadExposureList(db.client, scope, { filters: { assignee: "me" }, sort: "priority", limit: 2 });
    if (!page.ok) throw new Error(page.error);
    expect(page.exposures.map((e) => e.id)).toEqual([id(1), id(2)]);
    expect(asked[0]).toEqual({ p_owner: "o1", p_filters: { assignee: "me" }, p_now: NOW.toISOString(), p_sort: "priority", p_after: null, p_limit: 3 });
    const next = await loadExposureList(db.client, scope, { filters: {}, sort: "priority", cursor: page.nextCursor, limit: 500 });
    expect(asked[1]).toMatchObject({ p_after: { k: "88", id: id(2) }, p_limit: 101 });
    expect(next.ok && next.nextCursor).toBeNull();
  });

  it("answers 400 for a bad cursor, 503 before the migration and 500 otherwise", async () => {
    const db = memoryDb();
    const ask = (cursor?: string) => loadExposureList(db.client, scope, { filters: {}, sort: "due", cursor });
    expect(await ask("nope")).toMatchObject({ ok: false, status: 400 });
    expect(await ask()).toMatchObject({ ok: false, status: 503 });
    db.fail({ table: "rpc", op: "threat_exposure_page", message: "boom" });
    expect(await ask()).toMatchObject({ ok: false, status: 500 });
  });
});

describe("groups and counts", () => {
  it("reads numbers, and never turns a failed count into 0", async () => {
    const db = memoryDb();
    db.functions.threat_exposure_groups = ({ p_group }) => [{ group_key: p_group === "none" ? null : "nemesiis", group_label: p_group === "none" ? null : "NemesIIS", total: "12", exposed: "3", possibly: "1", overdue: "2", top_priority: 89 }];
    expect(await loadExposureGroups(db.client, scope, {}, "threat")).toEqual({ ok: true, groups: [{ key: "nemesiis", label: "NemesIIS", total: 12, exposed: 3, possibly: 1, overdue: 2, topPriority: 89 }] });
    expect(await countExposures(db.client, scope, {})).toBe(12);
    db.functions.threat_exposure_groups = () => [];
    expect(await countExposures(db.client, scope, {})).toBe(0);
    db.fail({ table: "rpc", op: "threat_exposure_groups", message: "boom" });
    expect(await countExposures(db.client, scope, {})).toBeNull();
  });
});
