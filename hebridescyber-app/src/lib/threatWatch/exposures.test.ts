import { describe, expect, it } from "vitest";
import { decodeCursor, encodeCursor, EXPOSURE_PAGE_MAX, loadExposurePage, loadYourStatus, toExposureView } from "./exposures";
import { memoryDb } from "./testDb";

const OWNER = "o1";
const uuid = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const evidence = (observed: Record<string, unknown>) => ({ source: "web_scan", observed, ruleId: "web-iis", catalogueVersion: 1, observedAt: "2026-12-01T00:00:00.000Z" });

const row = (n: number, over: Record<string, unknown> = {}) => ({
  id: uuid(n),
  owner: OWNER,
  threat_id: "t1",
  asset_id: "a1",
  verdict: "possibly_exposed",
  confidence: "low",
  reason: "version_unknown",
  evidence: evidence({ product: "IIS", version: null }),
  status: "open",
  check_error: null,
  first_seen_at: "2026-12-01T00:00:00.000Z",
  last_checked_at: "2026-12-14T00:00:00.000Z",
  last_changed_at: `2026-12-${String(10 + (n % 5)).padStart(2, "0")}T00:00:00.000Z`,
  ...over,
});

describe("toExposureView", () => {
  it("puts the reason, confidence and status in words", () => {
    const v = toExposureView(row(1) as never, { kind: "web_host", label: "www.example.test" });
    expect(v).toMatchObject({
      asset: { kind: "web_host", kindLabel: "Website", label: "www.example.test" },
      verdictLabel: "Possibly exposed",
      confidenceLabel: "Low",
      confidenceText: "Only the product name was visible in the website's response.",
      statusLabel: "Open",
      caveat: null,
      checkError: null,
    });
    expect(v.reasonText).toContain("We can see IIS, but not which version");
  });

  it("adds the caveat to Not seen and explains a failed last check", () => {
    const notSeen = toExposureView(row(1, { verdict: "not_seen", reason: "not_seen", status: null, evidence: evidence({ product: "IIS" }) }) as never, { kind: "service", label: "x" });
    expect(notSeen.caveat).toContain("isn't proof");
    expect(notSeen.statusLabel).toBeNull();
    const failed = toExposureView(row(1, { check_error: { reason: "source_failed", note: "the scan failed", at: "2026-12-14T00:00:00.000Z" } }) as never, { kind: "device", label: "PC" });
    expect(failed.checkError?.text).toBe("Couldn't check: the scan failed. We're showing the last result we could confirm.");
    expect(failed.confidenceText).toContain("device agent");
    const error = toExposureView(row(1, { verdict: "error", reason: "source_stale", evidence: evidence({ note: "the agent is quiet" }) }) as never, { kind: "kit_item", label: "k" });
    expect(error.confidenceText).toBe("We couldn't read the evidence this time.");
    expect(error.reasonText).toBe("Couldn't check: the agent is quiet.");
  });

  it("copes with a missing asset, odd evidence and an unknown reason", () => {
    const v = toExposureView(row(1, { evidence: null, reason: "something_new" }) as never, undefined);
    expect(v.asset).toEqual({ kind: "web_host", kindLabel: "Website", label: "Unknown asset" });
    expect(v.reasonText).toBe("");
    expect(v.evidence.source).toBe("unknown");
    expect(toExposureView(row(1) as never, { kind: "kit_item", label: "k" }).confidenceText).toBe("You listed this kit without a version.");
  });
});

describe("cursors", () => {
  it("round-trips and refuses anything we didn't issue", () => {
    const c = encodeCursor({ last_changed_at: "2026-12-14T00:00:00.123+00:00", id: uuid(7) });
    expect(decodeCursor(c)).toEqual({ at: "2026-12-14T00:00:00.123+00:00", id: uuid(7) });
    expect(decodeCursor("not a cursor!")).toBeNull();
    expect(decodeCursor(Buffer.from("2026-12-14T00:00:00Z|not-a-uuid").toString("base64url"))).toBeNull();
    expect(decodeCursor(Buffer.from(`yesterday|${uuid(1)}`).toString("base64url"))).toBeNull();
    expect(decodeCursor(Buffer.from(`2026-12-14T00:00:00Z|${uuid(1)}|x`).toString("base64url"))).toBeNull();
    expect(decodeCursor("")).toBeNull();
  });
});

describe("loadExposurePage", () => {
  const seed = () =>
    memoryDb({
      threat_exposures: [...Array.from({ length: 7 }, (_, i) => row(i + 1)), row(99, { owner: "someone-else" })],
      threat_assets: [{ id: "a1", owner: OWNER, kind: "web_host", label: "www.example.test" }],
    });

  it("pages newest-changed first without repeats or gaps", async () => {
    const db = seed();
    const seen: string[] = [];
    let cursor: string | null = null;
    for (let i = 0; i < 5; i++) {
      const page = await loadExposurePage(db.client, OWNER, "t1", { cursor, limit: 3 });
      if (!page.ok) throw new Error(page.error);
      seen.push(...page.exposures.map((e) => e.id));
      cursor = page.nextCursor;
      if (!cursor) break;
    }
    expect(seen).toHaveLength(7);
    expect(new Set(seen).size).toBe(7);
    expect(seen).not.toContain(uuid(99));
    const times = seen.map((id) => db.rows("threat_exposures").find((r) => r.id === id)!.last_changed_at as string);
    expect([...times].sort().reverse()).toEqual(times);
  });

  it("clamps the page size and labels the assets", async () => {
    const db = seed();
    const page = await loadExposurePage(db.client, OWNER, "t1", { limit: 10_000 });
    expect(page.ok && page.exposures.length).toBe(7);
    expect(page.ok && page.exposures[0].asset.label).toBe("www.example.test");
    expect(EXPOSURE_PAGE_MAX).toBe(100);
    const empty = await loadExposurePage(db.client, OWNER, "nope");
    expect(empty).toEqual({ ok: true, exposures: [], nextCursor: null });
  });

  it("answers 400 on a bad cursor, 503 before the migration and 500 on a failed read", async () => {
    expect(await loadExposurePage(seed().client, OWNER, "t1", { cursor: "bogus!" })).toMatchObject({ ok: false, status: 400 });
    const missing = seed();
    missing.fail({ table: "threat_exposures", op: "select", message: "no table", code: "42P01" });
    expect(await loadExposurePage(missing.client, OWNER, "t1")).toMatchObject({ ok: false, status: 503 });
    const broken = seed();
    broken.fail({ table: "threat_exposures", op: "select", message: "boom" });
    expect(await loadExposurePage(broken.client, OWNER, "t1")).toEqual({ ok: false, status: 500, error: "boom" });
    const assetsBroken = seed();
    assetsBroken.fail({ table: "threat_assets", op: "select", message: "boom" });
    expect(await loadExposurePage(assetsBroken.client, OWNER, "t1")).toMatchObject({ ok: false, status: 500 });
  });
});

describe("loadYourStatus", () => {
  it("maps the summaries, and is empty with no threats or before the migration", async () => {
    const db = memoryDb({
      threat_owner_summaries: [
        { owner: OWNER, threat_id: "t1", exposed: 1, possibly: 2, not_seen: 3, error: 4, fixed: 5, check_failed: 6, updated_at: "2026-12-14T00:00:00.000Z" },
        { owner: "x", threat_id: "t1", exposed: 9, possibly: 9, not_seen: 9, error: 9, fixed: 9, check_failed: 9, updated_at: "2026-12-14T00:00:00.000Z" },
      ],
    });
    const r = await loadYourStatus(db.client, OWNER, ["t1", "t2"]);
    expect(r.ok && Object.fromEntries(r.byThreat)).toEqual({ t1: { exposed: 1, possibly: 2, notSeen: 3, error: 4, fixed: 5, checkFailed: 6, updatedAt: "2026-12-14T00:00:00.000Z" } });
    expect(await loadYourStatus(db.client, OWNER, [])).toMatchObject({ ok: true });
    db.fail({ table: "threat_owner_summaries", op: "select", message: "missing", code: "42P01", once: true });
    const pending = await loadYourStatus(db.client, OWNER, ["t1"]);
    expect(pending.ok && pending.byThreat.size).toBe(0);
    db.fail({ table: "threat_owner_summaries", op: "select", message: "boom" });
    expect(await loadYourStatus(db.client, OWNER, ["t1"])).toEqual({ ok: false, error: "boom" });
  });
});
