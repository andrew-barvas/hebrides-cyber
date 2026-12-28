import { describe, expect, it } from "vitest";
import { cleanDays, compareEstateMap, compareThreatWatch, type CheckDay, type ThreatRow } from "./compare";
import type { ExistingAsset, ExistingSource, SourceKind } from "./sync";

const NOW = new Date("2027-01-10T04:00:00.000Z");
const ago = (days: number) => new Date(NOW.getTime() - days * 86_400_000).toISOString();

const source = (kind: SourceKind, over: Partial<ExistingSource> = {}): ExistingSource => ({ source: kind, sourceId: `${kind}-1`, discoveredVia: null, firstLinkedAt: ago(40), lastSeenAt: ago(2), removedAt: null, removedReason: null, ...over });
const asset = (kind: ExistingAsset["kind"], key: string, over: Partial<ExistingAsset> = {}): ExistingAsset => ({
  id: `reg-${key}`, kind, assetKey: key, label: key, status: "active", statusReason: "seen", retiredAt: null, reappearedAt: null, criticality: "normal", environment: null, contextUpdatedAt: null,
  firstSeenAt: ago(40), lastSeenAt: ago(2), internetFacingDerived: null, internetFacingDerivedAt: null, sources: [source(kind === "device" ? "agent_device" : kind === "kit_item" ? "kit_item" : "scan_inventory")], ...over,
});
const threat = (kind: ThreatRow["kind"], key: string, link: string | null = `reg-${key}`): ThreatRow => ({ kind, asset_key: key, register_asset_id: link });
const ALL = { web: true, kit: true, devices: true };
const tw = (register: ExistingAsset[], rows: ThreatRow[], scans: Record<string, string> = {}, covered = ALL) => compareThreatWatch({ register, threat: rows, scannedAt: new Map(Object.entries(scans)), covered, now: NOW });

describe("compareThreatWatch", () => {
  it("agrees when both lists hold the same assets, a service through its website", () => {
    const r = tw([asset("web_host", "a.test"), asset("device", "device:1")], [threat("web_host", "a.test"), threat("device", "device:1"), threat("service", "a.test:22/tcp", "reg-a.test")]);
    expect(r).toEqual({ compared: 3, explained: [], unexplained: [] });
  });

  it("can't explain an asset only Threat Watch has, or a link to the wrong asset", () => {
    const r = tw([asset("web_host", "a.test")], [threat("web_host", "a.test", "reg-other"), threat("kit_item", "kit:9", null), threat("service", "b.test:22/tcp", null)]);
    expect(r.unexplained).toEqual([
      { ref: "web_host|a.test", reason: "wrong_link" },
      { ref: "kit_item|kit:9", reason: "not_in_register" },
      { ref: "service|b.test:22/tcp", reason: "not_in_register" },
    ]);
  });

  it("explains a row not linked yet, and a retired asset still watched", () => {
    const r = tw([asset("web_host", "a.test"), asset("web_host", "old.test", { status: "retired", statusReason: null })], [threat("web_host", "a.test", null), threat("web_host", "old.test")]);
    expect(r.unexplained).toEqual([]);
    expect(r.explained).toEqual([{ ref: "web_host|a.test", reason: "not_linked_yet" }, { ref: "web_host|old.test", reason: "retired" }]);
  });

  it("explains assets Threat Watch has no reason to hold", () => {
    const register = [
      asset("web_host", "found.test"),
      asset("web_host", "today.test"),
      asset("web_host", "gone.test", { status: "unknown", statusReason: "source_removed" }),
      asset("device", "device:new", { lastSeenAt: null }),
      asset("kit_item", "kit:new", { sources: [source("kit_item", { firstLinkedAt: ago(0.2) })] }),
    ];
    expect(tw(register, [], { "today.test": ago(0.1) }).unexplained).toEqual([]);
    expect(tw(register, [], { "today.test": ago(0.1) }).explained.map((d) => d.reason)).toEqual(["not_scanned", "too_new", "gone", "never_reported", "too_new"]);
  });

  it("can't explain a scanned site, a reporting device or old kit that Threat Watch is missing", () => {
    const r = tw([asset("web_host", "a.test"), asset("device", "device:1"), asset("kit_item", "kit:1")], [], { "a.test": ago(3) });
    expect(r.unexplained.map((d) => d.reason)).toEqual(["not_in_threat_watch", "not_in_threat_watch", "not_in_threat_watch"]);
  });

  it("explains what the plan doesn't cover", () => {
    const r = tw([asset("web_host", "a.test"), asset("device", "device:1"), asset("kit_item", "kit:1")], [], { "a.test": ago(3) }, { web: false, kit: false, devices: false });
    expect(r.unexplained).toEqual([]);
    expect(new Set(r.explained.map((d) => d.reason))).toEqual(new Set(["not_covered"]));
  });
});

describe("compareEstateMap", () => {
  const inv = (hostname: string, review_state: "candidate" | "accepted" | "rejected" = "accepted") => ({ hostname, review_state });

  it("agrees on the same hosts, whatever their case", () => {
    expect(compareEstateMap([asset("web_host", "a.test"), asset("device", "device:1")], [inv("A.test")])).toEqual({ compared: 1, explained: [], unexplained: [] });
  });

  it("agrees when a rejected host is retired in the register", () => {
    expect(compareEstateMap([asset("web_host", "no.test", { status: "retired" })], [inv("no.test", "rejected")]).unexplained).toEqual([]);
  });

  it("can't explain a rejected host still listed, or a host missing from either list", () => {
    const r = compareEstateMap([asset("web_host", "no.test"), asset("web_host", "reg.test")], [inv("no.test", "rejected"), inv("inv.test")]);
    expect(r.unexplained).toEqual([
      { ref: "web_host|inv.test", reason: "not_in_register" },
      { ref: "web_host|no.test", reason: "rejected_still_listed" },
      { ref: "web_host|reg.test", reason: "not_in_inventory" },
    ]);
  });

  it("explains a retired host, a monitored site never scanned, and a name that isn't a host", () => {
    const r = compareEstateMap([asset("web_host", "old.test", { status: "retired" }), asset("web_host", "new.test", { sources: [source("monitored_target")] })], [inv("old.test"), inv("*.wild.test")]);
    expect(r.unexplained).toEqual([]);
    expect(r.explained.map((d) => d.reason).sort()).toEqual(["not_a_hostname", "not_scanned", "retired"]);
  });
});

describe("cleanDays", () => {
  const day = (d: string, unexplained: number, ok = true, owner = "o1"): CheckDay => ({ day: d, owner, ok, unexplained });

  it("counts clean days since the last unexplained difference in any account", () => {
    expect(cleanDays([day("2027-01-01", 0), day("2027-01-02", 1), day("2027-01-03", 0), day("2027-01-04", 0)])).toBe(2);
    expect(cleanDays([day("2027-01-03", 0), day("2027-01-03", 2, true, "o2"), day("2027-01-04", 0)])).toBe(1);
  });
  it("never counts a day that failed or didn't run", () => {
    expect(cleanDays([day("2027-01-01", 0), day("2027-01-02", 0, false), day("2027-01-05", 0)])).toBe(2);
    expect(cleanDays([])).toBe(0);
  });
});
