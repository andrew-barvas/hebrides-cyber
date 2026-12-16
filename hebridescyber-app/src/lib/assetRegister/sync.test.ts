import { describe, expect, it } from "vitest";
import { buildTargetContexts } from "../estatePriority";
import {
  computeStatus,
  foldTargetContext,
  isEmptyPlan,
  planAssetSync,
  type AssetSyncPlan,
  type ExistingAsset,
  type SourceObservation,
} from "./sync";

const now = new Date("2026-12-14T12:00:00Z");
const daysAgo = (d: number) => new Date(now.getTime() - d * 86_400_000).toISOString();

const host = (key: string, over: Partial<SourceObservation> = {}): SourceObservation => ({
  kind: "web_host",
  assetKey: key,
  label: key,
  source: "scan_inventory",
  sourceId: `inv-${key}`,
  discoveredVia: null,
  seenAt: daysAgo(1),
  ...over,
});

const target = (key: string, id: string, criticality: "low" | "normal" | "high", environment: "production" | "staging" | null = null): SourceObservation =>
  host(key, { source: "monitored_target", sourceId: id, discoveredVia: "customer", seenAt: null, context: { criticality, environment } });

const device = (id: string, over: Partial<SourceObservation> = {}): SourceObservation => ({
  kind: "device",
  assetKey: `device:${id}`,
  label: `PC ${id}`,
  source: "agent_device",
  sourceId: id,
  discoveredVia: "agent",
  seenAt: daysAgo(1),
  ...over,
});

const kit = (id: string, label = "Office router"): SourceObservation => ({
  kind: "kit_item",
  assetKey: `kit:${id}`,
  label,
  source: "kit_item",
  sourceId: id,
  discoveredVia: "customer",
  seenAt: null,
});

/** Applies a plan to an in-memory register, as the store would, so a second run can be planned. */
function apply(existing: ExistingAsset[], plan: AssetSyncPlan): ExistingAsset[] {
  const byRef = new Map(existing.map((a) => [`${a.kind}|${a.assetKey}`, structuredClone(a)]));
  let n = existing.length;
  for (const i of plan.inserts) {
    byRef.set(i.ref, {
      id: `a${++n}`,
      kind: i.kind,
      assetKey: i.asset_key,
      label: i.label,
      status: i.status,
      statusReason: i.status_reason,
      retiredAt: null,
      reappearedAt: i.reappeared_at,
      criticality: i.criticality,
      environment: i.environment,
      contextUpdatedAt: null,
      firstSeenAt: i.first_seen_at,
      lastSeenAt: i.last_seen_at,
      internetFacingDerived: i.internet_facing_derived,
      internetFacingDerivedAt: i.internet_facing_derived_at,
      sources: [],
    });
  }
  for (const u of plan.updates) {
    const a = byRef.get(u.ref)!;
    const p = u.patch;
    if (p.label !== undefined) a.label = p.label;
    if (p.status !== undefined) a.status = p.status;
    if (p.status_reason !== undefined) a.statusReason = p.status_reason;
    if (p.reappeared_at !== undefined) a.reappearedAt = p.reappeared_at;
    if (p.criticality !== undefined) a.criticality = p.criticality;
    if (p.environment !== undefined) a.environment = p.environment;
    if (p.first_seen_at !== undefined) a.firstSeenAt = p.first_seen_at;
    if (p.last_seen_at !== undefined) a.lastSeenAt = p.last_seen_at;
    if (p.internet_facing_derived !== undefined) a.internetFacingDerived = p.internet_facing_derived;
    if (p.internet_facing_derived_at !== undefined) a.internetFacingDerivedAt = p.internet_facing_derived_at;
  }
  for (const s of plan.sources) {
    const a = byRef.get(s.ref)!;
    const next = {
      source: s.source,
      sourceId: s.source_id,
      discoveredVia: s.discovered_via,
      firstLinkedAt: s.first_linked_at,
      lastSeenAt: s.last_seen_at,
      removedAt: s.removed_at,
      removedReason: s.removed_reason,
    };
    const i = a.sources.findIndex((x) => x.source === s.source && x.sourceId === s.source_id);
    if (i >= 0) a.sources[i] = next;
    else a.sources.push(next);
  }
  return [...byRef.values()];
}

const run = (existing: ExistingAsset[], observations: SourceObservation[], opts: Partial<Parameters<typeof planAssetSync>[0]> = {}) => {
  const plan = planAssetSync({ existing, observations, now, ...opts });
  return { plan, after: apply(existing, plan) };
};

const find = (assets: ExistingAsset[], key: string) => assets.find((a) => a.assetKey === key)!;

describe("planAssetSync: new assets", () => {
  it("registers each host, device and kit item once, with its source and a first_seen event", () => {
    const { plan, after } = run([], [host("a.example"), target("a.example", "mt1", "normal"), device("d1"), kit("k1")]);
    expect(plan.inserts.map((i) => i.ref).sort()).toEqual(["device|device:d1", "kit_item|kit:k1", "web_host|a.example"]);
    expect(find(after, "a.example").sources.map((s) => s.source).sort()).toEqual(["monitored_target", "scan_inventory"]);
    expect(plan.events.filter((e) => e.kind === "first_seen")).toHaveLength(3);
    expect(find(after, "a.example")).toMatchObject({ status: "active", statusReason: "seen", firstSeenAt: daysAgo(1), lastSeenAt: daysAgo(1) });
    expect(find(after, "kit:k1")).toMatchObject({ status: "active", statusReason: "seen", label: "Office router" });
  });

  it("collapses an http and an https monitored target for one host, taking the higher criticality", () => {
    const { plan, after } = run([], [target("a.example", "mt-http", "high", "staging"), target("a.example", "mt-https", "normal", "production")]);
    expect(plan.inserts).toHaveLength(1);
    expect(find(after, "a.example")).toMatchObject({ criticality: "high", environment: "staging" });
    expect(find(after, "a.example").sources).toHaveLength(2);
  });

  it("says a monitored site we haven't scanned yet was never observed, not gone", () => {
    const { after } = run([], [target("new.example", "mt1", "normal")]);
    expect(find(after, "new.example")).toMatchObject({ status: "unknown", statusReason: "never_observed" });
  });

  it("registers a device first met already revoked, as unknown with its link removed", () => {
    const { plan, after } = run([], [device("d9", { revokedAt: daysAgo(2) })]);
    expect(find(after, "device:d9")).toMatchObject({ status: "unknown", statusReason: "source_removed" });
    expect(find(after, "device:d9").sources[0]).toMatchObject({ removedReason: "revoked", removedAt: daysAgo(2) });
    expect(plan.events.map((e) => e.kind)).toEqual(["first_seen", "source_removed"]);
  });

  it("records the derived internet-facing evidence when the scan reached the host", () => {
    const { after } = run([], [host("a.example", { reachedAt: daysAgo(3) })]);
    expect(find(after, "a.example")).toMatchObject({ internetFacingDerived: true, internetFacingDerivedAt: daysAgo(3) });
  });
});

describe("planAssetSync: idempotence", () => {
  it("plans nothing on a second run with the same inputs", () => {
    const obs = [host("a.example", { reachedAt: daysAgo(1) }), target("a.example", "mt1", "high"), device("d1"), kit("k1")];
    const first = run([], obs, { completeSources: ["monitored_target", "scan_inventory", "agent_device", "kit_item"] });
    const second = planAssetSync({ existing: first.after, observations: obs, completeSources: ["monitored_target", "scan_inventory", "agent_device", "kit_item"], now });
    expect(isEmptyPlan(second)).toBe(true);
  });

  it("treats the same instant written differently as unchanged", () => {
    const first = run([], [host("a.example", { seenAt: "2026-12-13T12:00:00.000Z" })]).after;
    const second = planAssetSync({ existing: first, observations: [host("a.example", { seenAt: "2026-12-13T12:00:00+00:00" })], now });
    expect(isEmptyPlan(second)).toBe(true);
  });
});

describe("planAssetSync: seen again", () => {
  it("moves last seen forward, never back", () => {
    const first = run([], [host("a.example", { seenAt: daysAgo(5) })]).after;
    const newer = run(first, [host("a.example", { seenAt: daysAgo(1) })]).after;
    expect(find(newer, "a.example").lastSeenAt).toBe(daysAgo(1));
    const older = run(newer, [host("a.example", { seenAt: daysAgo(9) })]);
    expect(find(older.after, "a.example")).toMatchObject({ lastSeenAt: daysAgo(1), firstSeenAt: daysAgo(9) });
  });

  it("links a second source with an event and keeps a stored discovered-via", () => {
    const first = run([], [host("a.example", { discoveredVia: null })]).after;
    const { plan, after } = run(first, [host("a.example", { source: "easm", sourceId: "inv-a.example", discoveredVia: "crt.sh" })]);
    expect(plan.events).toContainEqual({ ref: "web_host|a.example", kind: "source_linked", from_value: null, to_value: "easm", detail: { discovered_via: "crt.sh" } });
    expect(find(after, "a.example").sources.find((s) => s.source === "easm")?.discoveredVia).toBe("crt.sh");
    const again = run(after, [host("a.example", { discoveredVia: "subfinder" })]).after;
    expect(find(again, "a.example").sources.find((s) => s.source === "scan_inventory")?.discoveredVia).toBe("subfinder");
  });

  it("follows a device rename", () => {
    const first = run([], [device("d1")]).after;
    const { plan } = run(first, [device("d1", { label: "Reception PC" })]);
    expect(plan.updates[0].patch.label).toBe("Reception PC");
  });
});

describe("planAssetSync: staleness by window and kind", () => {
  it("a host unseen for 14 days goes unknown, not seen recently", () => {
    const first = run([], [host("a.example", { seenAt: daysAgo(13) })]).after;
    expect(find(first, "a.example").status).toBe("active");
    const later = planAssetSync({ existing: first, observations: [], now: new Date(now.getTime() + 2 * 86_400_000) });
    expect(later.updates[0].patch).toMatchObject({ status: "unknown", status_reason: "not_seen_recently" });
    expect(later.events).toContainEqual(expect.objectContaining({ kind: "status_changed", from_value: "active", to_value: "unknown" }));
  });

  it("a device goes unknown after 7 days without a report; kit never goes stale", () => {
    const first = run([], [device("d1", { seenAt: daysAgo(8) }), kit("k1")]).after;
    expect(find(first, "device:d1")).toMatchObject({ status: "unknown", statusReason: "not_seen_recently" });
    expect(find(first, "kit:k1").status).toBe("active");
  });

  it("an enrolled device that never reported is never_observed", () => {
    expect(find(run([], [device("d2", { seenAt: null })]).after, "device:d2")).toMatchObject({ status: "unknown", statusReason: "never_observed" });
  });

  it("comes back to active when seen again", () => {
    const stale = run([], [host("a.example", { seenAt: daysAgo(30) })]).after;
    expect(find(stale, "a.example").status).toBe("unknown");
    const { plan } = run(stale, [host("a.example", { seenAt: daysAgo(0) })]);
    expect(plan.updates[0].patch).toMatchObject({ status: "active", status_reason: "seen" });
  });

  it("expires derived internet-facing evidence after 14 days", () => {
    const first = run([], [host("a.example", { reachedAt: daysAgo(13) })]).after;
    const later = planAssetSync({ existing: first, observations: [], now: new Date(now.getTime() + 2 * 86_400_000) });
    expect(later.updates[0].patch.internet_facing_derived).toBeNull();
  });
});

describe("planAssetSync: sources removed", () => {
  it("a revoked device goes unknown with source_removed", () => {
    const first = run([], [device("d1")]).after;
    const { plan, after } = run(first, [device("d1", { revokedAt: daysAgo(0) })]);
    expect(find(after, "device:d1")).toMatchObject({ status: "unknown", statusReason: "source_removed" });
    expect(find(after, "device:d1").sources[0]).toMatchObject({ removedReason: "revoked" });
    expect(plan.events.map((e) => e.kind)).toEqual(expect.arrayContaining(["source_removed", "status_changed"]));
  });

  it("a deleted kit item, missing from a complete read, marks its link removed and the asset unknown", () => {
    const first = run([], [kit("k1"), kit("k2")]).after;
    const { plan, after } = run(first, [kit("k2")], { completeSources: ["kit_item"] });
    expect(find(after, "kit:k1")).toMatchObject({ status: "unknown", statusReason: "source_removed" });
    expect(find(after, "kit:k1").sources[0]).toMatchObject({ removedReason: "deleted" });
    expect(find(after, "kit:k2").status).toBe("active");
    expect(plan.inserts).toHaveLength(0);
  });

  it("a deleted monitored target leaves the host active while a scan still sees it", () => {
    const first = run([], [host("a.example"), target("a.example", "mt1", "high")]).after;
    const { after } = run(first, [host("a.example")], { completeSources: ["monitored_target", "scan_inventory"] });
    const a = find(after, "a.example");
    expect(a.status).toBe("active");
    expect(a.sources.find((s) => s.source === "monitored_target")?.removedReason).toBe("deleted");
    // Nobody edited it, so it goes back to the default the site list implied.
    expect(a.criticality).toBe("normal");
  });

  it("a partial (hook) read never removes links it didn't look at", () => {
    const first = run([], [kit("k1"), kit("k2")]).after;
    const { plan } = run(first, [kit("k2")]);
    expect(isEmptyPlan(plan)).toBe(true);
  });

  it("restores a removed link when the source lists the row again", () => {
    const first = run([], [kit("k1")]).after;
    const removed = run(first, [], { completeSources: ["kit_item"] }).after;
    const { plan, after } = run(removed, [kit("k1")], { completeSources: ["kit_item"] });
    expect(find(after, "kit:k1")).toMatchObject({ status: "active" });
    expect(plan.events).toContainEqual(expect.objectContaining({ kind: "source_linked", detail: { restored: true } }));
  });
});

describe("planAssetSync: a failed read changes nothing (rule 7)", () => {
  it("ignores the failed source's observations and leaves its assets exactly as they were", () => {
    const first = run([], [kit("k1"), device("d1"), host("a.example", { seenAt: daysAgo(30) })]).after;
    const plan = planAssetSync({
      existing: first,
      observations: [kit("k9"), device("d1", { revokedAt: daysAgo(0) })],
      completeSources: ["kit_item", "agent_device"],
      failedSources: ["kit_item", "agent_device", "scan_inventory"],
      now: new Date(now.getTime() + 40 * 86_400_000),
    });
    expect(isEmptyPlan(plan)).toBe(true);
  });

  it("never treats a failed complete read as every row deleted", () => {
    const first = run([], [kit("k1")]).after;
    const plan = planAssetSync({ existing: first, observations: [], completeSources: ["kit_item"], failedSources: ["kit_item"], now });
    expect(isEmptyPlan(plan)).toBe(true);
  });
});

describe("planAssetSync: retired assets", () => {
  const retired = (over: Partial<ExistingAsset> = {}): ExistingAsset => {
    const base = find(run([], [host("old.example", { seenAt: daysAgo(40) })]).after, "old.example");
    return { ...base, status: "retired", statusReason: null, retiredAt: daysAgo(20), ...over };
  };

  it("never overrides retired, even when stale or source-less", () => {
    const plan = planAssetSync({ existing: [retired()], observations: [], completeSources: ["scan_inventory"], now });
    expect(plan.updates.every((u) => u.patch.status === undefined)).toBe(true);
  });

  it("flags a retired asset seen again, once, and keeps it retired", () => {
    const { plan, after } = run([retired()], [host("old.example", { seenAt: daysAgo(1) })]);
    expect(find(after, "old.example")).toMatchObject({ status: "retired", reappearedAt: daysAgo(1) });
    expect(plan.events).toContainEqual(expect.objectContaining({ kind: "reappeared" }));
    const again = run(after, [host("old.example", { seenAt: daysAgo(0) })]);
    expect(again.plan.events.some((e) => e.kind === "reappeared")).toBe(false);
  });

  it("doesn't flag a sighting from before it was retired", () => {
    const { plan } = run([retired()], [host("old.example", { seenAt: daysAgo(25) })]);
    expect(plan.events.some((e) => e.kind === "reappeared")).toBe(false);
  });
});

describe("planAssetSync: context back-fill (§4.2)", () => {
  it("never overwrites context a person has set", () => {
    const first = run([], [target("a.example", "mt1", "high")]).after;
    const edited = first.map((a) => ({ ...a, criticality: "low" as const, contextUpdatedAt: daysAgo(1) }));
    const { plan } = run(edited, [target("a.example", "mt1", "high", "production")]);
    expect(plan.updates.some((u) => u.patch.criticality !== undefined || u.patch.environment !== undefined)).toBe(false);
  });

  it("gives every host the same context buildTargetContexts gives it today", () => {
    const rows = [
      { target_url: "https://a.example", criticality: "low", environment: "staging" },
      { target_url: "http://a.example", criticality: "high", environment: null },
      { target_url: "https://b.example", criticality: "normal", environment: "production" },
      { target_url: "http://b.example", criticality: "normal", environment: "staging" },
      { target_url: "https://c.example", criticality: "high", environment: "test" },
    ] as const;
    const obs = rows.map((r, i) => target(new URL(r.target_url).hostname, `mt${i}`, r.criticality, r.environment as "production" | "staging" | null));
    const { after } = run([], obs);
    const today = buildTargetContexts(rows.map((r) => ({ ...r })));
    for (const [h, c] of today) expect({ criticality: find(after, h).criticality, environment: find(after, h).environment }).toEqual(c);
  });
});

describe("foldTargetContext", () => {
  it("matches buildTargetContexts' fold, including environment on a rise", () => {
    expect(foldTargetContext([])).toBeNull();
    expect(foldTargetContext([{ criticality: "low", environment: "staging" }, { criticality: "high", environment: null }])).toEqual({ criticality: "high", environment: "staging" });
    expect(foldTargetContext([{ criticality: "normal", environment: null }, { criticality: "normal", environment: "production" }])).toEqual({ criticality: "normal", environment: null });
    expect(foldTargetContext([{ criticality: "bogus" as "low", environment: null }])).toEqual({ criticality: "normal", environment: null });
  });
});

describe("computeStatus", () => {
  it("covers every reason", () => {
    expect(computeStatus("web_host", [], now)).toEqual({ status: "unknown", reason: "source_removed" });
    expect(computeStatus("web_host", [{ lastSeenAt: daysAgo(1), removedAt: daysAgo(0) }], now)).toEqual({ status: "unknown", reason: "source_removed" });
    expect(computeStatus("kit_item", [{ lastSeenAt: null, removedAt: null }], now)).toEqual({ status: "active", reason: "seen" });
    expect(computeStatus("device", [{ lastSeenAt: null, removedAt: null }], now)).toEqual({ status: "unknown", reason: "never_observed" });
    expect(computeStatus("device", [{ lastSeenAt: daysAgo(6), removedAt: null }], now)).toEqual({ status: "active", reason: "seen" });
    expect(computeStatus("service", [{ lastSeenAt: daysAgo(15), removedAt: null }], now)).toEqual({ status: "unknown", reason: "not_seen_recently" });
  });
});
