// planAssetSync(): the one decision function behind the asset register's
// event hooks and its daily reconcile job (docs/ASSET-REGISTER.md §3.7, §4.4,
// §7). Both call it, so they can't drift. Pure: it reads the assets it is
// given and the observations the caller made, and returns the writes. The
// store (store.ts) does the I/O.
//
// Rules it enforces:
//   - Never deletes an asset. A source row that disappears marks its link
//     `removed_at`; the asset goes `unknown` and a person decides.
//   - A failed source read changes nothing (rule 7): observations from a
//     failed source are ignored, and any asset with a live link from it is
//     left exactly as it was.
//   - Staleness: a web host no source has seen for 14 days, or a device with
//     no report for 7, becomes `unknown` / `not_seen_recently`. Kit items are
//     declared, not observed, so they are `active` while the row exists.
//   - The sync never overrides `retired`. A retired asset seen again stays
//     retired and gets `reappeared_at`.
//   - Idempotent: a second run with the same inputs plans no writes.
import { CRITICALITIES, type Criticality, type Environment } from "../targetCriticality";
import { freshEvidence } from "./internetFacing";
import { assetRef, clipLabel, type AssetKind } from "./keys";

export const SOURCE_KINDS = ["monitored_target", "scan_inventory", "easm", "scan_finding", "agent_device", "kit_item", "cloud_account"] as const;
export type SourceKind = (typeof SOURCE_KINDS)[number];

export const ASSET_STATUSES = ["active", "retired", "unknown"] as const;
export type AssetStatus = (typeof ASSET_STATUSES)[number];

export const STATUS_REASONS = ["seen", "not_seen_recently", "source_removed", "never_observed"] as const;
export type StatusReason = (typeof STATUS_REASONS)[number];

export const REMOVED_REASONS = ["deleted", "revoked", "not_seen"] as const;
export type RemovedReason = (typeof REMOVED_REASONS)[number];

export const EVENT_KINDS = [
  "first_seen",
  "source_linked",
  "source_removed",
  "status_changed",
  "context_changed",
  "tagged",
  "untagged",
  "relation_changed",
  "reappeared",
] as const;
export type AssetEventKind = (typeof EVENT_KINDS)[number];

/** Days without a sighting before an asset is `unknown` (the same windows as Threat Watch's "What we can't see"). */
export const STALE_DAYS: Record<AssetKind, number | null> = { web_host: 14, service: 14, device: 7, kit_item: null };

const DAY_MS = 24 * 60 * 60 * 1000;

export type TargetContextValue = { criticality: Criticality; environment: Environment | null };
export const DEFAULT_CONTEXT: TargetContextValue = { criticality: "normal", environment: null };

/** What one source says about one asset this run. */
export type SourceObservation = {
  kind: AssetKind;
  assetKey: string;
  label: string;
  source: SourceKind;
  sourceId: string;
  discoveredVia: string | null;
  /** cloud_account only: what the customer calls it there, and where it runs. */
  sourceName?: string;
  /** When this source last saw the asset. Null when it never has: a monitored site not yet scanned, a device that has never reported. */
  seenAt: string | null;
  /** When this source first saw it, when it keeps that. */
  firstSeenAt?: string | null;
  /** The source row exists but no longer counts: a revoked device. */
  revokedAt?: string | null;
  /** monitored_target only: the site's criticality and environment (067), for the back-fill. */
  context?: TargetContextValue;
  /** web_host: when our scanner last reached it from the internet. */
  reachedAt?: string | null;
};

export type ExistingSource = {
  source: SourceKind;
  sourceId: string;
  /** Set only on a link this run saw, so a write never blanks a stored one. */
  sourceName?: string;
  discoveredVia: string | null;
  firstLinkedAt: string;
  lastSeenAt: string | null;
  removedAt: string | null;
  removedReason: RemovedReason | null;
};

export type ExistingAsset = {
  id: string;
  kind: AssetKind;
  assetKey: string;
  label: string;
  status: AssetStatus;
  statusReason: StatusReason | null;
  retiredAt: string | null;
  reappearedAt: string | null;
  criticality: Criticality;
  environment: Environment | null;
  /** Set when a person last edited context; null means the context is still the back-fill's. */
  contextUpdatedAt: string | null;
  firstSeenAt: string | null;
  lastSeenAt: string | null;
  internetFacingDerived: boolean | null;
  internetFacingDerivedAt: string | null;
  sources: ExistingSource[];
};

/** The asset columns the sync writes (snake_case, as stored). */
export type AssetSyncColumns = {
  label: string;
  status: AssetStatus;
  status_reason: StatusReason | null;
  status_changed_at: string;
  reappeared_at: string | null;
  criticality: Criticality;
  environment: Environment | null;
  first_seen_at: string | null;
  last_seen_at: string | null;
  internet_facing_derived: boolean | null;
  internet_facing_derived_at: string | null;
};

export type AssetInsert = AssetSyncColumns & { ref: string; kind: AssetKind; asset_key: string };
export type AssetUpdate = { id: string; ref: string; patch: Partial<AssetSyncColumns> };
export type SourceWrite = {
  ref: string;
  source: SourceKind;
  source_id: string;
  source_name?: string;
  discovered_via: string | null;
  first_linked_at: string;
  last_seen_at: string | null;
  removed_at: string | null;
  removed_reason: RemovedReason | null;
};
export type EventWrite = {
  ref: string;
  kind: AssetEventKind;
  from_value: string | null;
  to_value: string | null;
  detail: Record<string, unknown> | null;
};

export type AssetSyncPlan = {
  inserts: AssetInsert[];
  updates: AssetUpdate[];
  sources: SourceWrite[];
  events: EventWrite[];
};

export type AssetSyncInput = {
  existing: ExistingAsset[];
  observations: SourceObservation[];
  /** Sources whose complete set was read for this owner: an existing link from one of them that wasn't observed is removed (`deleted`). */
  completeSources?: readonly SourceKind[];
  /** Sources whose read failed. Nothing about them changes this run. */
  failedSources?: readonly SourceKind[];
  now: Date;
};

const CRIT_ORDER: Record<Criticality, number> = { low: 0, normal: 1, high: 2 };

const asCriticality = (v: unknown): Criticality => ((CRITICALITIES as readonly unknown[]).includes(v) ? (v as Criticality) : "normal");

/**
 * Criticality and environment for one host from its monitored targets, in the
 * order given: exactly `buildTargetContexts()`'s fold (estatePriority.ts), so
 * the back-fill gives every host the context Fix First already uses. The
 * higher criticality wins; on a rise the environment is the riser's, else the
 * one already held.
 */
export function foldTargetContext(values: readonly TargetContextValue[]): TargetContextValue | null {
  let out: TargetContextValue | null = null;
  for (const v of values) {
    const crit = asCriticality(v.criticality);
    const prev = out as TargetContextValue | null; // a cast: TS narrows the loop variable to null
    if (!prev || CRIT_ORDER[crit] > CRIT_ORDER[prev.criticality]) {
      out = { criticality: crit, environment: v.environment ?? prev?.environment ?? null };
    }
  }
  return out;
}

const later = (a: string | null, b: string | null): string | null => {
  if (!a) return b;
  if (!b) return a;
  return Date.parse(b) > Date.parse(a) ? b : a;
};
const earlier = (a: string | null, b: string | null): string | null => {
  if (!a) return b;
  if (!b) return a;
  return Date.parse(b) < Date.parse(a) ? b : a;
};

const linkKey = (source: SourceKind, sourceId: string) => `${source}|${sourceId}`;

/** active / unknown, with the reason, from an asset's links after this run. */
export function computeStatus(
  kind: AssetKind,
  links: ReadonlyArray<Pick<ExistingSource, "lastSeenAt" | "removedAt">>,
  now: Date
): { status: "active" | "unknown"; reason: StatusReason } {
  const live = links.filter((l) => !l.removedAt);
  if (live.length === 0) return { status: "unknown", reason: "source_removed" };
  const window = STALE_DAYS[kind];
  if (window === null) return { status: "active", reason: "seen" };
  const latest = live.reduce<string | null>((acc, l) => later(acc, l.lastSeenAt), null);
  if (!latest) return { status: "unknown", reason: "never_observed" };
  return now.getTime() - Date.parse(latest) <= window * DAY_MS ? { status: "active", reason: "seen" } : { status: "unknown", reason: "not_seen_recently" };
}

type Working = {
  existing: ExistingAsset | null;
  kind: AssetKind;
  assetKey: string;
  ref: string;
  links: Map<string, ExistingSource>;
  label: string;
  observations: SourceObservation[];
};

export function planAssetSync(input: AssetSyncInput): AssetSyncPlan {
  const now = input.now;
  const nowIso = now.toISOString();
  const failed = new Set(input.failedSources ?? []);
  const complete = new Set((input.completeSources ?? []).filter((s) => !failed.has(s)));
  const plan: AssetSyncPlan = { inserts: [], updates: [], sources: [], events: [] };

  const assets = new Map<string, Working>();
  for (const a of input.existing) {
    const ref = assetRef(a.kind, a.assetKey);
    assets.set(ref, {
      existing: a,
      kind: a.kind,
      assetKey: a.assetKey,
      ref,
      links: new Map(a.sources.map((s) => [linkKey(s.source, s.sourceId), { ...s }])),
      label: a.label,
      observations: [],
    });
  }

  for (const obs of input.observations) {
    if (failed.has(obs.source) || !obs.assetKey) continue;
    const ref = assetRef(obs.kind, obs.assetKey);
    let w = assets.get(ref);
    if (!w) {
      w = { existing: null, kind: obs.kind, assetKey: obs.assetKey, ref, links: new Map(), label: clipLabel(obs.label || obs.assetKey), observations: [] };
      assets.set(ref, w);
    }
    w.observations.push(obs);
  }

  for (const w of assets.values()) {
    const prior = w.existing;
    // Rule 7: an asset with a live link from a failed source is left as it is.
    if (prior && prior.sources.some((s) => !s.removedAt && failed.has(s.source))) continue;

    const observedLinks = new Set<string>();
    const sourceWrites: SourceWrite[] = [];
    const events: EventWrite[] = [];
    let reachedAt: string | null = null;
    let reappearedFrom: string | null = null;

    for (const obs of w.observations) {
      const key = linkKey(obs.source, obs.sourceId);
      observedLinks.add(key);
      reachedAt = later(reachedAt, obs.reachedAt ?? null);
      const link = w.links.get(key);
      const revoked = Boolean(obs.revokedAt);
      if (!link) {
        const created: ExistingSource = {
          source: obs.source,
          sourceId: obs.sourceId,
          ...(obs.sourceName !== undefined ? { sourceName: clipLabel(obs.sourceName) } : {}),
          discoveredVia: obs.discoveredVia,
          firstLinkedAt: nowIso,
          lastSeenAt: obs.seenAt,
          removedAt: revoked ? (obs.revokedAt as string) : null,
          removedReason: revoked ? "revoked" : null,
        };
        w.links.set(key, created);
        sourceWrites.push(toWrite(w.ref, created));
        if (prior) events.push({ ref: w.ref, kind: "source_linked", from_value: null, to_value: obs.source, detail: obs.discoveredVia ? { discovered_via: obs.discoveredVia } : null });
        if (revoked) events.push({ ref: w.ref, kind: "source_removed", from_value: obs.source, to_value: "revoked", detail: null });
      } else {
        const next: ExistingSource = {
          ...link,
          ...(obs.sourceName !== undefined ? { sourceName: clipLabel(obs.sourceName) } : {}),
          discoveredVia: link.discoveredVia ?? obs.discoveredVia,
          lastSeenAt: later(link.lastSeenAt, obs.seenAt),
          removedAt: revoked ? link.removedAt ?? (obs.revokedAt as string) : null,
          removedReason: revoked ? (link.removedAt ? link.removedReason : "revoked") : null,
        };
        if (revoked && !link.removedAt) events.push({ ref: w.ref, kind: "source_removed", from_value: obs.source, to_value: "revoked", detail: null });
        if (!revoked && link.removedAt) events.push({ ref: w.ref, kind: "source_linked", from_value: null, to_value: obs.source, detail: { restored: true } });
        if (sourceChanged(link, next)) {
          w.links.set(key, next);
          sourceWrites.push(toWrite(w.ref, next));
        }
      }
      // A retired asset seen again stays retired, flagged once per retirement.
      if (prior?.status === "retired" && obs.seenAt && !revoked && prior.retiredAt && Date.parse(obs.seenAt) > Date.parse(prior.retiredAt)) {
        const alreadyFlagged = prior.reappearedAt && Date.parse(prior.reappearedAt) > Date.parse(prior.retiredAt);
        if (!alreadyFlagged) reappearedFrom = later(reappearedFrom, obs.seenAt);
      }
    }

    // A complete read that no longer lists a linked row: the row was deleted.
    for (const [key, link] of w.links) {
      if (link.removedAt || observedLinks.has(key) || !complete.has(link.source)) continue;
      const next: ExistingSource = { ...link, removedAt: nowIso, removedReason: "deleted" };
      w.links.set(key, next);
      sourceWrites.push(toWrite(w.ref, next));
      events.push({ ref: w.ref, kind: "source_removed", from_value: link.source, to_value: "deleted", detail: null });
    }

    const links = [...w.links.values()];
    const liveLinks = links.filter((l) => !l.removedAt);

    // Label: the device or kit item's own name follows a rename; a host's label is its key.
    const labelObs = w.observations.find((o) => !o.revokedAt && o.label) ?? w.observations[0];
    const label = labelObs ? clipLabel(labelObs.label || w.assetKey) : w.label;

    // Context: until a person edits it, it is the monitored sites' own (back-fill, §4.2).
    let context: TargetContextValue = prior ? { criticality: prior.criticality, environment: prior.environment } : DEFAULT_CONTEXT;
    if (!prior?.contextUpdatedAt) {
      const fromTargets = foldTargetContext(w.observations.filter((o) => o.source === "monitored_target" && !o.revokedAt && o.context).map((o) => o.context as TargetContextValue));
      if (fromTargets) context = fromTargets;
      else if (prior && !liveLinks.some((l) => l.source === "monitored_target") && prior.sources.some((s) => s.source === "monitored_target")) context = DEFAULT_CONTEXT;
    }

    // Derived internet-facing: fresh evidence only, never false.
    const derivedAt = later(prior?.internetFacingDerivedAt ?? null, reachedAt);
    const derived = freshEvidence(derivedAt, now) ? true : null;

    const firstSeen = w.observations.reduce<string | null>((acc, o) => earlier(acc, o.firstSeenAt ?? o.seenAt), prior?.firstSeenAt ?? null);
    const lastSeen = liveLinks.reduce<string | null>((acc, l) => later(acc, l.lastSeenAt), null) ?? prior?.lastSeenAt ?? null;

    let status: AssetStatus;
    let reason: StatusReason | null;
    if (prior?.status === "retired") {
      status = "retired";
      reason = prior.statusReason;
    } else {
      const computed = computeStatus(w.kind, links, now);
      status = computed.status;
      reason = computed.reason;
    }

    const row: AssetSyncColumns = {
      label,
      status,
      status_reason: reason,
      status_changed_at: nowIso,
      reappeared_at: reappearedFrom ?? prior?.reappearedAt ?? null,
      criticality: context.criticality,
      environment: context.environment,
      first_seen_at: firstSeen,
      last_seen_at: lastSeen,
      internet_facing_derived: derived,
      internet_facing_derived_at: derivedAt,
    };

    if (!prior) {
      // A brand-new asset with only removed links (a revoked device seen for the first time) is still registered.
      plan.inserts.push({ ref: w.ref, kind: w.kind, asset_key: w.assetKey, ...row });
      plan.events.push({ ref: w.ref, kind: "first_seen", from_value: null, to_value: w.observations[0]?.source ?? null, detail: null });
      plan.events.push(...events.filter((e) => e.kind === "source_removed"));
      plan.sources.push(...sourceWrites);
      continue;
    }

    const patch: Partial<AssetSyncColumns> = {};
    if (row.label !== prior.label) patch.label = row.label;
    if (row.status !== prior.status || row.status_reason !== prior.statusReason) {
      patch.status = row.status;
      patch.status_reason = row.status_reason;
      patch.status_changed_at = nowIso;
      events.push({ ref: w.ref, kind: "status_changed", from_value: prior.status, to_value: row.status, detail: { reason: row.status_reason } });
    }
    if (row.reappeared_at !== prior.reappearedAt) {
      patch.reappeared_at = row.reappeared_at;
      events.push({ ref: w.ref, kind: "reappeared", from_value: null, to_value: row.reappeared_at, detail: null });
    }
    if (row.criticality !== prior.criticality) patch.criticality = row.criticality;
    if (row.environment !== prior.environment) patch.environment = row.environment;
    if (row.first_seen_at !== prior.firstSeenAt) patch.first_seen_at = row.first_seen_at;
    if (row.last_seen_at !== prior.lastSeenAt) patch.last_seen_at = row.last_seen_at;
    if (row.internet_facing_derived !== prior.internetFacingDerived) patch.internet_facing_derived = row.internet_facing_derived;
    if (row.internet_facing_derived_at !== prior.internetFacingDerivedAt) patch.internet_facing_derived_at = row.internet_facing_derived_at;

    if (Object.keys(patch).length > 0) plan.updates.push({ id: prior.id, ref: w.ref, patch });
    plan.sources.push(...sourceWrites);
    plan.events.push(...events);
  }

  return plan;
}

function toWrite(ref: string, s: ExistingSource): SourceWrite {
  return {
    ref,
    source: s.source,
    source_id: s.sourceId,
    ...(s.sourceName !== undefined ? { source_name: s.sourceName } : {}),
    discovered_via: s.discoveredVia,
    first_linked_at: s.firstLinkedAt,
    last_seen_at: s.lastSeenAt,
    removed_at: s.removedAt,
    removed_reason: s.removedReason,
  };
}

function sourceChanged(a: ExistingSource, b: ExistingSource): boolean {
  return a.discoveredVia !== b.discoveredVia || a.lastSeenAt !== b.lastSeenAt || a.removedAt !== b.removedAt || a.removedReason !== b.removedReason;
}

/** True when a plan writes nothing (the reconcile job's "no change" run). */
export const isEmptyPlan = (p: AssetSyncPlan): boolean => p.inserts.length + p.updates.length + p.sources.length + p.events.length === 0;
