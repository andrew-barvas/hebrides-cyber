// @vitest-environment node
import { describe, expect, it } from "vitest";
import { isThreatItem, threatCounts, threatDraftItems, threatOutcome, threatSummarySentence } from "./lookoutThreatItems";
import type { FixReport } from "./threatWatch/fixEvidence";
import { exposureTimeline } from "./threatWatch/timeline";
import type { ReportAsset, ThreatReportItem } from "./threatWatch/tracker";
import { STATUS_LABELS, type ExposureStatus } from "./threatWatch/transitions";

const NOW = new Date("2026-12-26T12:00:00Z");
const PERIOD = { start: "2026-11-26", end: "2026-12-26" };

function asset(id: string, status: ExposureStatus, openedAt: string, over: Partial<ReportAsset> & { verifiedAt?: string } = {}): ReportAsset {
  const { verifiedAt = null, ...rest } = over;
  const row = { status, first_seen_at: openedAt, first_alerted_at: null, patched_at: null, verified_at: verifiedAt };
  return { exposureId: id, label: `${id}.test`, kindLabel: "Website", verdict: "exposed", status, statusLabel: STATUS_LABELS[status], timeline: exposureTimeline(row, [], NOW), dueAt: null, acceptedUntil: null, checkFailingSince: null, lastCheckedAt: "2026-12-26T06:00:00Z", ...rest };
}
const threat = (name: string, assets: ReportAsset[], over: Partial<ThreatReportItem> = {}): ThreatReportItem =>
  ({ threatId: name, slug: name, name, severity: "high", cves: ["CVE-2026-1111"], dates: { disclosedAt: null, kevDateAdded: null, publishedAt: null }, metrics: {}, assets, ...over }) as ThreatReportItem;
const read = (...threats: ThreatReportItem[]): FixReport => ({ ok: true, threats });

describe("threatCounts", () => {
  it("counts what opened, was confirmed fixed and is still open, from the first second of the period to the last", () => {
    const report = read(
      threat("A", [
        asset("before", "open", "2026-11-25T23:59:59Z"),
        asset("first", "open", "2026-11-26T00:00:00Z"),
        asset("last", "open", "2026-12-26T23:59:59Z"),
        asset("fixed-before", "verified_fixed", "2026-11-01T00:00:00Z", { verifiedAt: "2026-11-25T23:59:59Z" }),
        asset("fixed-first", "verified_fixed", "2026-11-01T00:00:00Z", { verifiedAt: "2026-11-26T00:00:00Z" }),
      ]),
    );
    expect(threatCounts(report, PERIOD)).toMatchObject({ opened: 2, fixed: 1, stillOpen: 3 });
  });

  it("never counts a patch nobody confirmed, an accepted risk or one no longer seen as fixed", () => {
    const at = "2026-12-01T00:00:00Z";
    const report = read(threat("A", [asset("p", "patched_unverified", at), asset("r", "risk_accepted", at), asset("g", "no_longer_seen", at), asset("n", "not_affected", at)]));
    expect(threatCounts(report, PERIOD)).toMatchObject({ opened: 4, fixed: 0, stillOpen: 1, accepted: 1 });
  });
});

describe("threatSummarySentence", () => {
  const at = "2026-12-01T00:00:00Z";
  it("says how many are only possible, and never that they are affected", () => {
    const text = threatSummarySentence(read(threat("A", [asset("a", "open", at), asset("b", "open", at, { verdict: "possibly_exposed" })])), PERIOD);
    expect(text).toBe("Threat Watch raised 2 new flags for major threats, none was confirmed fixed and 2 are still open (1 only possibly exposed).");
  });
  it("counts one system with two threats as two flags, not two systems", () => {
    const text = threatSummarySentence(read(threat("A", [asset("a", "open", at)]), threat("B", [asset("a", "open", at)])), PERIOD);
    expect(text).toContain("2 new flags");
    expect(text).not.toMatch(/systems/);
  });
  it("mentions accepted risks and checks that didn't work", () => {
    const text = threatSummarySentence(read(threat("A", [asset("a", "open", at, { verdict: "error" }), asset("r", "risk_accepted", at)])), PERIOD);
    expect(text).toContain("1 is still open (1 we couldn't check)");
    expect(text).toContain("The risk was accepted on 1 more, which isn't a fix.");
  });
  it("says nothing without Threat Watch, without threats, or when it couldn't be read", () => {
    for (const r of [null, read(), { ok: false } as const]) expect(threatSummarySentence(r, PERIOD)).toBe("");
  });
});

describe("threatDraftItems", () => {
  const at = "2026-12-01T00:00:00Z";
  it("offers what is still open, left out until the analyst ticks it, in Threat Watch's own words", () => {
    const items = threatDraftItems(read(threat("Leaky Box", [asset("a", "open", at), asset("b", "open", at, { verdict: "possibly_exposed" }), asset("c", "patched_unverified", at), asset("d", "verified_fixed", at, { verifiedAt: at }), asset("e", "risk_accepted", at)])), 11);
    expect(items.map((i) => i.title)).toEqual(["Leaky Box (CVE-2026-1111): Exposed", "Leaky Box (CVE-2026-1111): Exposed. Patched, not yet confirmed", "Leaky Box (CVE-2026-1111): Possibly exposed"]);
    expect(items[0]).toEqual({ host: "a.test", check_id: "threat:a", severity: "high", title: items[0].title, priority: 11, analyst_note: "", business_impact: "", included: false });
    expect(items.map((i) => i.priority)).toEqual([11, 12, 13]);
    expect(items.every((i) => !i.included && isThreatItem(i.check_id))).toBe(true);
    expect(isThreatItem("tls.weak-protocol")).toBe(false);
  });
  it("puts the worst first and stops at 20", () => {
    const many = Array.from({ length: 25 }, (_, i) => asset(`m${i}`, "open", at));
    const items = threatDraftItems(read(threat("Medium", many, { severity: "medium" }), threat("Crit", [asset("c", "open", at)], { severity: "critical" }), threat("Kev", [asset("k", "open", at)], { dates: { disclosedAt: null, kevDateAdded: "2026-12-01", publishedAt: null } })), 1);
    expect(items).toHaveLength(20);
    expect(items.slice(0, 2).map((i) => i.check_id)).toEqual(["threat:k", "threat:c"]);
  });
  it("offers nothing it couldn't read", () => {
    expect(threatDraftItems({ ok: false }, 1)).toEqual([]);
    expect(threatDraftItems(null, 1)).toEqual([]);
  });
});

describe("threatOutcome", () => {
  const at = "2026-11-01T00:00:00Z";
  const since = Date.parse("2026-11-25T23:59:59Z");
  const of = (a: ReportAsset | undefined) => threatOutcome(a, since);
  it("only says fixed when a check confirmed it", () => {
    expect(of(asset("a", "verified_fixed", at, { verifiedAt: "2026-12-10T08:00:00Z" }))).toEqual({ outcome: "fixed", fixedOn: "2026-12-10" });
    expect(of(asset("a", "patched_unverified", at)).outcome).toBe("patched");
    expect(of(asset("a", "no_longer_seen", at)).outcome).toBe("gone");
    expect(of(asset("a", "risk_accepted", at)).outcome).toBe("accepted");
    expect(of(asset("a", "not_affected", at)).outcome).toBe("not_applicable");
  });
  it("keeps possible as possible, and needs a working check since the last report to say still there", () => {
    expect(of(asset("a", "open", at)).outcome).toBe("open");
    expect(of(asset("a", "open", at, { verdict: "possibly_exposed" })).outcome).toBe("possible");
    expect(of(asset("a", "open", at, { verdict: "error" })).outcome).toBe("not_checked");
    expect(of(asset("a", "open", at, { checkFailingSince: "2026-12-01T00:00:00Z" })).outcome).toBe("not_checked");
    expect(of(asset("a", "open", at, { lastCheckedAt: "2026-11-20T00:00:00Z" })).outcome).toBe("not_checked");
    expect(of(undefined)).toEqual({ outcome: "not_checked", fixedOn: null });
  });
});
