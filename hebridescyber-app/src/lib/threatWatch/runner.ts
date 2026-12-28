// The Threat Watch engine run (docs/THREAT-WATCH.md §10.1–§10.3), called by
// src/scripts/run-threat-watch.ts.
//
// 1. Catch-up: every account whose inputs changed since the last successful
//    run (a scan finished, an agent reported, kit was edited), every newly
//    published threat version, and once a day every account, is queued in
//    threat_eval_jobs. The window starts at the watermark, so a run GitHub
//    skipped is covered by the next.
// 2. Drain: jobs are claimed with SKIP LOCKED and evaluated. An owner job
//    loads that account's observations once and evaluates every published
//    threat against them in memory (evaluateOwner).
// 3. Writes only what changed (reconcile.ts), keeps per-owner summaries for
//    the board, and moves the watermark only when nothing failed.
//
// A failed source is never "nothing found": its assets become Couldn't check,
// and Exposed records keep their verdict (rule 7). A failed database write
// fails the job, which is retried, and the run exits 1.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "../audit";
import { readsRegister } from "../assetRegister/readSwitch";
import { isMissingSchemaError } from "../dbErrors";
import { EVIDENCE_STATUSES } from "../scanEvidence";
import { forPublicLog } from "../publicLog";
import { loadEligibleOwners, type OwnerContext } from "../emergingThreatAlerts";
import { compactFacts, sha256, stableJson, type ObservedAsset } from "./assets";
import { readSnapshot, type ThreatSnapshot } from "./catalogue";
import { threatWatchEnabled } from "./config";
import { evaluateThreat } from "./engine";
import { mergeObservations, readOwnerSources, type StoredAsset } from "./observe";
import { PAGE_ROWS, readAllById, readAllRows, type ReadAll } from "../pagedRead";
import { readForThreats, readPublishedThreats } from "./catalogueReads";
import type { AssetKind } from "./reasons";
import { readImportantAssets, refreshPriorities } from "./priorityWrite";
import { withdrawStatement } from "./riskAcceptance";
import { closeVerifiedThreatTickets } from "./threatTickets";
import { claimEvalJobs, enqueueEvalJobs, finishEvalJob, type EvalJob, type EvalJobInput } from "./queue";
import { emptyCounts, planExposure, sameCounts, summarise, type EventDraft, type ExposurePatch, type ExposureRow, type SummaryCounts } from "./reconcile";
import { policyFromRow, type SlaPolicyRow } from "../slaMonitoring";
import { episodeStart, EPISODE_KINDS, type DeadlinePolicy, type TimelineEvent } from "./timeline";
import { linkToRegister, storedFromRegister } from "./registerList";
import { needsOpenedAt, trackerInsert, trackerPatch } from "./trackerFields";
import { catchUpSince, fullSweepDue, readRun, recordRun, RUN_JOBS, succeededRecently } from "./watermark";

export type PublishedThreat = {
  id: string;
  slug: string;
  version: number;
  snapshot: ThreatSnapshot;
  /** The earliest KEV listing among its CVEs, which sets the 14-day deadline. Null or absent: not on KEV. */
  kevDateAdded?: string | null;
};

/**
 * Every published threat at its current version. A snapshot that can't be read
 * is skipped. `kevDates: false` is for a caller that sets no deadlines (the
 * scan report's snapshot): it leaves `kevDateAdded` out, and a failed KEV read
 * can't cost it the matches.
 */
export async function loadPublishedSnapshots(supabase: SupabaseClient, opts: { kevDates?: boolean } = {}): Promise<PublishedThreat[]> {
  const rows = await readPublishedThreats(supabase);
  if (rows.length === 0) return [];
  const versions = await readForThreats<{ id: string; threat_id: string; version: number; snapshot: unknown }>(supabase, "threat_versions", "id, threat_id, version, snapshot", rows.map((r) => r.id));
  if (!versions.ok) throw new Error(`Could not load threat versions: ${versions.error.message}`);
  const kev = opts.kevDates === false ? null : await loadKevDates(supabase, rows.map((r) => r.id));
  const byKey = new Map(versions.rows.map((v) => [`${v.threat_id}:${v.version}`, v.snapshot]));
  const out: PublishedThreat[] = [];
  for (const r of rows) {
    const snapshot = readSnapshot(byKey.get(`${r.id}:${r.current_version}`));
    if (snapshot) out.push({ id: r.id, slug: r.slug, version: r.current_version, snapshot: { ...snapshot, rules: Array.isArray(snapshot.rules) ? snapshot.rules : [] }, ...(kev ? { kevDateAdded: kev.get(r.id) ?? null } : {}) });
  }
  return out;
}

/** Each threat's earliest KEV listing. Throws when it can't be read: a deadline set without it would be too late. */
async function loadKevDates(supabase: SupabaseClient, threatIds: string[]): Promise<Map<string, string>> {
  const read = await readForThreats<{ id: string; threat_id: string; kev_date_added: string | null }>(supabase, "threat_cves", "id, threat_id, kev_date_added", threatIds);
  if (!read.ok) throw new Error(`Could not load KEV dates: ${read.error.message}`);
  const kev = new Map<string, string>();
  for (const c of read.rows) {
    const known = kev.get(c.threat_id);
    if (c.kev_date_added && (!known || c.kev_date_added < known)) kev.set(c.threat_id, c.kev_date_added);
  }
  return kev;
}

export const EXPOSURE_COLUMNS =
  "id, threat_id, asset_id, verdict, confidence, reason, evidence, evidence_hash, catalogue_version, status, check_error, first_seen_at, last_checked_at, last_changed_at, verified_at, patched_at, due_at, sla_breached_at, accepted_until";

/**
 * The account's own deadlines for an asset: by severity, for threats the
 * 14-day rule doesn't cover, and its shorter limit where the asset is one of
 * its most important. The defaults when it set none. A deadline stays as it
 * was first set, so one that can't be worked out stops the job, which is retried.
 */
async function readDeadlines(supabase: SupabaseClient, ownerId: string): Promise<(kind: AssetKind, key: string) => DeadlinePolicy> {
  // Every column, so this works on either side of migration 166.
  const { data, error } = await supabase.from("sla_policies").select("*").eq("owner", ownerId).maybeSingle();
  if (error && !isMissingSchemaError(error)) throw new Error(`Could not read the account's deadlines: ${error.message}`);
  const { days, threatImportantDays } = policyFromRow(error ? null : (data as SlaPolicyRow | null));
  if (threatImportantDays === null) return () => days;
  const important = await readImportantAssets(supabase, ownerId);
  return (kind, key) => (important(kind, key) ? { ...days, atMost: threatImportantDays } : days);
}

/** When each of these exposures opened (episodeStart()), from its event log. */
async function readOpenedAt(supabase: SupabaseClient, rows: ExposureRow[]): Promise<Map<string, string>> {
  const events = new Map<string, TimelineEvent[]>();
  for (const batch of chunks(rows, 200)) {
    const { data, error } = await supabase.from("threat_exposure_events").select("exposure_id, at, kind, from_value").in("exposure_id", batch.map((r) => r.id)).in("kind", EPISODE_KINDS).order("id", { ascending: false }).limit(1000);
    if (error) throw new Error(`Could not read when exposures opened: ${error.message}`);
    for (const e of (data ?? []) as Array<TimelineEvent & { exposure_id: string }>) events.set(e.exposure_id, [...(events.get(e.exposure_id) ?? []), e]);
  }
  const out = new Map<string, string>();
  for (const [id, list] of events) {
    const start = episodeStart(list);
    if (start) out.set(id, start);
  }
  return out;
}

export type OwnerEvalResult = {
  ownerId: string;
  assets: number;
  assessments: number;
  inserted: number;
  updated: number;
  touched: number;
  events: number;
  removedAssets: number;
  summariesWritten: number;
  /** Exposures someone else changed while we evaluated, left for a second pass. */
  conflicts: number;
  /** The scan each website was judged on: host to scan id. */
  scansUsed: Record<string, string>;
  /** Sources that failed for this account (their assets are Couldn't check). */
  sourceNotes: string[];
  /** Final counts per threat id, for logs and dry runs. */
  counts: Record<string, SummaryCounts>;
};

const chunks = <T>(items: T[], size: number): T[][] => {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
};

/** What threat_assets should hold for an observed asset, or null when the stored row is still right. */
export function assetWrite(asset: ObservedAsset, stored: StoredAsset | undefined): { label: string; facts: unknown; facts_hash: string; last_seen_at: string | null } | null {
  if (asset.health.state !== "ok") {
    // A source that failed or went stale keeps the last good facts.
    return stored ? null : { label: asset.label, facts: {}, facts_hash: "", last_seen_at: null };
  }
  const facts = compactFacts(asset.facts);
  const factsHash = sha256(stableJson(facts)).slice(0, 32);
  const lastSeen = asset.observedAt ?? stored?.last_seen_at ?? null;
  if (stored && stored.label === asset.label && stored.facts_hash === factsHash && stored.last_seen_at === lastSeen) return null;
  return { label: asset.label, facts, facts_hash: factsHash, last_seen_at: lastSeen };
}

/**
 * One account, every published threat. Throws when a read the engine can't
 * do without, or a write, fails (the job is retried). dryRun reads and
 * evaluates but writes nothing.
 */
export async function evaluateOwner(supabase: SupabaseClient, owner: OwnerContext, threats: PublishedThreat[], now: Date, opts: { dryRun?: boolean; /** This is the second pass after a conflict. */ again?: boolean } = {}): Promise<OwnerEvalResult> {
  const nowIso = now.toISOString();
  const ownerId = owner.ownerId;
  const result: OwnerEvalResult = { ownerId, assets: 0, assessments: 0, inserted: 0, updated: 0, touched: 0, events: 0, removedAssets: 0, summariesWritten: 0, conflicts: 0, scansUsed: {}, sourceNotes: [], counts: {} };

  const storedRead = await readAllById<StoredAsset>((after) => {
    let q = supabase.from("threat_assets").select("id, kind, asset_key, label, facts, facts_hash, last_seen_at").eq("owner", ownerId);
    if (after) q = q.gt("id", after);
    return q.order("id", { ascending: true }).limit(PAGE_ROWS);
  });
  if (!storedRead.ok) throw new Error(`Could not load assets: ${storedRead.error.message}`);
  // Which list this run reads (docs/ASSET-REGISTER.md 6.6). An unreadable register fails the job, which is retried.
  const onRegister = readsRegister("threat_watch");
  const fromRegister = onRegister ? await storedFromRegister(supabase, ownerId, storedRead.rows, { create: !opts.dryRun }) : null;
  const stored = fromRegister?.stored ?? storedRead.rows;

  // Read before the evidence, so an exposure is never paired with evidence
  // older than its status: if it changes while we work, the guarded update
  // below leaves it alone. (A recheck's worker and the hourly run can overlap.)
  // Every one of them: a row we didn't see would be inserted again and fail.
  const exRead = await readAllById<ExposureRow>((after) => {
    let q = supabase.from("threat_exposures").select(EXPOSURE_COLUMNS).eq("owner", ownerId);
    if (after) q = q.gt("id", after);
    return q.order("id", { ascending: true }).limit(PAGE_ROWS);
  });
  if (!exRead.ok) throw new Error(`Could not load exposures: ${exRead.error.message}`);

  const sources = await readOwnerSources(supabase, owner, now);
  if (sources.web.ok) for (const s of sources.web.value) result.scansUsed[s.host] = s.scanId;
  for (const s of [sources.web, sources.kit, sources.devices]) if (s && !s.ok) result.sourceNotes.push(s.note);
  const merged = mergeObservations(sources, stored, now);
  result.assets = merged.assets.length;

  // ---- Assets ----
  const storedByKey = new Map(stored.map((s) => [`${s.kind}|${s.asset_key}`, s]));
  const idByKey = new Map(stored.map((s) => [`${s.kind}|${s.asset_key}`, s.id]));
  const assetRows = merged.assets
    .map((a) => ({ a, w: assetWrite({ ...a, label: fromRegister?.names(a.kind, a.key) ?? a.label }, storedByKey.get(`${a.kind}|${a.key}`)) }))
    .filter((x) => x.w !== null)
    .map(({ a, w }) => ({ owner: ownerId, kind: a.kind, asset_key: a.key, ...w!, updated_at: nowIso }));
  if (!opts.dryRun) {
    for (const batch of chunks(assetRows, 200)) {
      const { data, error } = await supabase.from("threat_assets").upsert(batch, { onConflict: "owner,kind,asset_key" }).select("id, kind, asset_key");
      if (error) throw new Error(`Could not save assets: ${error.message}`);
      for (const r of (data ?? []) as Array<{ id: string; kind: string; asset_key: string }>) idByKey.set(`${r.kind}|${r.asset_key}`, r.id);
    }
    if (merged.removed.length > 0) {
      const { error } = await supabase.from("threat_assets").delete().in("id", merged.removed.map((r) => r.id));
      if (error) throw new Error(`Could not remove assets: ${error.message}`);
    }
    const linked = await linkToRegister(supabase, ownerId, { create: onRegister });
    if (!linked.ok) {
      if (onRegister) throw new Error(`Could not tie assets to the register: ${linked.error}`);
      console.error(`[threatWatch] assets not tied to the register for account ${ownerId}: ${forPublicLog(linked.error)}`);
    }
  } else {
    for (const r of assetRows) if (!idByKey.has(`${r.kind}|${r.asset_key}`)) idByKey.set(`${r.kind}|${r.asset_key}`, `dry:${r.kind}|${r.asset_key}`);
  }
  result.removedAssets = merged.removed.length;
  const removedIds = new Set(merged.removed.map((r) => r.id));

  // ---- Exposures ----
  const existing = new Map(exRead.rows.map((r) => [`${r.threat_id}|${r.asset_id}`, r]));
  // The state after this run, for the summaries.
  const finalState = new Map<string, Pick<ExposureRow, "verdict" | "status" | "check_error" | "threat_id" | "asset_id">>();
  for (const [k, r] of existing) if (!removedIds.has(r.asset_id)) finalState.set(k, r);

  const deadlinesFor = await readDeadlines(supabase, ownerId);
  const deviceFacts = new Map(merged.assets.filter((a) => a.kind === "device").map((a) => [a.key, a.facts.device]));
  const threatById = new Map(threats.map((t) => [t.id, { severity: t.snapshot.severity, kevDateAdded: t.kevDateAdded ?? null }]));
  const opened = await readOpenedAt(supabase, [...existing.values()].filter((r) => threatById.has(r.threat_id) && needsOpenedAt(r, threatById.get(r.threat_id)!)));
  const inserts: Array<{ row: Record<string, unknown>; events: EventDraft[] }> = [];
  const updates: Array<{ prior: ExposureRow; patch: ExposurePatch; events: EventDraft[] }> = [];
  const touches: string[] = [];
  for (const t of threats) {
    const threat = threatById.get(t.id)!;
    for (const a of evaluateThreat(t.snapshot, merged.assets)) {
      result.assessments++;
      const assetId = idByKey.get(`${a.assetKind}|${a.assetKey}`);
      if (!assetId) continue;
      const key = `${t.id}|${assetId}`;
      const policy = deadlinesFor(a.assetKind, a.assetKey);
      const prior = existing.get(key) ?? null;
      const plan = planExposure(prior, a, nowIso);
      if (plan.action === "insert") {
        inserts.push({ row: { owner: ownerId, threat_id: t.id, asset_id: assetId, ...plan.row, ...trackerInsert(plan.row.status, threat, nowIso, policy) }, events: plan.events });
        finalState.set(key, { threat_id: t.id, asset_id: assetId, verdict: plan.row.verdict, status: plan.row.status, check_error: null });
        continue;
      }
      const planned = plan.action === "update" ? plan : { patch: {}, events: [] };
      const tracker = trackerPatch(prior!, planned.patch, { threat, policy, now: nowIso, device: deviceFacts.get(a.assetKey), openedAt: opened.get(prior!.id) ?? null });
      const patch = { ...planned.patch, ...tracker.patch };
      if (Object.keys(patch).length > 0) {
        updates.push({ prior: prior!, patch, events: [...planned.events, ...tracker.events] });
        finalState.set(key, { ...prior!, ...patch });
      } else {
        touches.push(prior!.id);
      }
    }
  }

  if (!opts.dryRun) {
    const events: Array<Record<string, unknown>> = [];
    const toEvents = (exposureId: string, drafts: EventDraft[]) => drafts.forEach((e) => events.push({ exposure_id: exposureId, owner: ownerId, at: nowIso, ...e }));
    for (const batch of chunks(inserts, 200)) {
      const { data, error } = await supabase.from("threat_exposures").insert(batch.map((b) => b.row)).select("id, threat_id, asset_id");
      if (error) throw new Error(`Could not save exposures: ${error.message}`);
      const idFor = new Map(((data ?? []) as Array<{ id: string; threat_id: string; asset_id: string }>).map((r) => [`${r.threat_id}|${r.asset_id}`, r.id]));
      for (const b of batch) {
        const id = idFor.get(`${b.row.threat_id}|${b.row.asset_id}`);
        if (id) toEvents(id, b.events);
      }
    }
    const verifiedIds: string[] = [];
    for (const u of updates) {
      let write = supabase.from("threat_exposures").update({ ...u.patch, last_checked_at: nowIso }).eq("id", u.prior.id).eq("last_changed_at", u.prior.last_changed_at);
      write = u.prior.status === null ? write.is("status", null) : write.eq("status", u.prior.status);
      const { data, error } = await write.select("id");
      if (error) throw new Error(`Could not update an exposure: ${error.message}`);
      if (((data ?? []) as unknown[]).length === 0) {
        result.conflicts++;
        continue;
      }
      toEvents(u.prior.id, u.events);
      const verified = u.events.find((e) => e.kind === "verified");
      if (verified) {
        verifiedIds.push(u.prior.id);
        await logAuditEvent(supabase, { actorId: null, ownerId, action: "threat_exposure.verified", resourceType: "threat_exposure", resourceId: u.prior.id, metadata: { from: verified.from_value, source: "threat-watch" } });
      }
      if (u.prior.status === "not_affected" && u.patch.status === "open") await withdrawStatement(supabase, ownerId, u.prior.id, nowIso);
    }
    // A confirmed fix closes the tickets made for it, where the account turned that on. Never throws.
    if (verifiedIds.length > 0) {
      const closed = await closeVerifiedThreatTickets(supabase, ownerId, verifiedIds);
      if (closed.failed > 0) result.sourceNotes.push(`${closed.failed} ticket(s) for confirmed fixes couldn't be closed; the next run tries again.`);
    }
    for (const batch of chunks(touches, 300)) {
      const { error } = await supabase.from("threat_exposures").update({ last_checked_at: nowIso }).in("id", batch);
      if (error) throw new Error(`Could not stamp exposures as checked: ${error.message}`);
    }
    for (const batch of chunks(events, 500)) {
      const { error } = await supabase.from("threat_exposure_events").insert(batch);
      if (error) throw new Error(`Could not log exposure events: ${error.message}`);
    }
    result.events = events.length;
  } else {
    result.events = inserts.reduce((n, i) => n + i.events.length, 0) + updates.reduce((n, u) => n + u.events.length, 0);
  }
  result.inserted = inserts.length;
  result.updated = updates.length;
  result.touched = touches.length;

  // ---- Summaries ----
  const rowsByThreat = new Map<string, Array<Pick<ExposureRow, "verdict" | "status" | "check_error">>>();
  for (const r of finalState.values()) rowsByThreat.set(r.threat_id, [...(rowsByThreat.get(r.threat_id) ?? []), r]);
  const { data: sumData, error: sumError } = await supabase.from("threat_owner_summaries").select("threat_id, exposed, possibly, not_seen, error, fixed, check_failed, catalogue_version").eq("owner", ownerId);
  if (sumError) throw new Error(`Could not load summaries: ${sumError.message}`);
  const prior = new Map(((sumData ?? []) as Array<SummaryCounts & { threat_id: string; catalogue_version: number }>).map((s) => [s.threat_id, s]));
  const summaryRows: Array<Record<string, unknown>> = [];
  for (const t of threats) {
    const counts = summarise(rowsByThreat.get(t.id) ?? []);
    result.counts[t.id] = counts;
    const before = prior.get(t.id);
    if (before ? sameCounts(before, counts) && before.catalogue_version === t.version : sameCounts(counts, emptyCounts())) continue;
    summaryRows.push({ owner: ownerId, threat_id: t.id, ...counts, catalogue_version: t.version, updated_at: nowIso });
  }
  if (!opts.dryRun && summaryRows.length > 0) {
    const { error } = await supabase.from("threat_owner_summaries").upsert(summaryRows, { onConflict: "owner,threat_id" });
    if (error) throw new Error(`Could not save summaries: ${error.message}`);
  }
  result.summariesWritten = summaryRows.length;

  // ---- Priority ----
  // Last, and from the database: it needs what people have added (mitigations,
  // criticality, an accepted risk) as well as what this run wrote.
  if (!opts.dryRun) {
    const priorities = await refreshPriorities(supabase, ownerId, { now });
    if (!priorities.ok) throw new Error(`Could not work out priorities: ${priorities.error}`);
  }
  if (result.conflicts > 0 && !opts.again) {
    const second = await evaluateOwner(supabase, owner, threats, now, { ...opts, again: true });
    return { ...second, inserted: result.inserted + second.inserted, updated: result.updated + second.updated, events: result.events + second.events, removedAssets: result.removedAssets + second.removedAssets };
  }
  return result;
}

// ---- The run ------------------------------------------------------------------------------------

export type RunOptions = {
  now?: Date;
  dryRun?: boolean;
  /** The scheduled backup run: stop if another succeeded within the last 2 hours and nothing is queued. */
  skipIfRecent?: boolean;
  worker?: string;
  /** Jobs drained per run, so one run can't overrun its workflow timeout. */
  maxJobs?: number;
  log?: (line: string) => void;
};

export type ThreatWatchRunSummary = {
  skipped: string | null;
  migrationPending: boolean;
  threats: number;
  queued: number;
  jobsDone: number;
  jobsFailed: number;
  owners: OwnerEvalResult[];
  /** Sources that failed for some account: shown as Couldn't check, a warning not a failure. */
  warnings: string[];
  errors: string[];
};

/** Accounts whose inputs changed since `since`: scans finished, agents reported, kit edited. */
async function changedOwners(supabase: SupabaseClient, since: string): Promise<Set<string>> {
  const owners = new Set<string>();
  type Changed = { id: string; owner: string };
  const reads: Array<[string, () => Promise<ReadAll<Changed>>]> = [
    ["scans", () => readAllRows<Changed>(() => supabase.from("scans").select("id, owner").in("status", EVIDENCE_STATUSES).gte("completed_at", since))],
    ["agent_devices", () => readAllRows<Changed>(() => supabase.from("agent_devices").select("id, owner").gte("last_seen_at", since))],
    ["kit_items", () => readAllRows<Changed>(() => supabase.from("kit_items").select("id, owner").gte("updated_at", since))],
  ];
  for (const [table, readAll] of reads) {
    const read = await readAll();
    if (!read.ok) {
      if (isMissingSchemaError(read.error)) continue;
      throw new Error(`Could not read changes in ${table}: ${read.error.message}`);
    }
    for (const r of read.rows) owners.add(r.owner);
  }
  return owners;
}

async function versionsSince(supabase: SupabaseClient, since: string): Promise<Array<{ threat_id: string; version: number }>> {
  const read = await readAllRows<{ id: string; threat_id: string; version: number }>(() => supabase.from("threat_versions").select("id, threat_id, version").gte("published_at", since));
  if (!read.ok) throw new Error(`Could not read new threat versions: ${read.error.message}`);
  return read.rows;
}

export async function runThreatWatch(supabase: SupabaseClient, opts: RunOptions = {}): Promise<ThreatWatchRunSummary> {
  const log = opts.log ?? (() => {});
  const now = opts.now ?? new Date();
  const nowIso = now.toISOString();
  const summary: ThreatWatchRunSummary = { skipped: null, migrationPending: false, threats: 0, queued: 0, jobsDone: 0, jobsFailed: 0, owners: [], warnings: [], errors: [] };
  if (!threatWatchEnabled()) return { ...summary, skipped: "THREAT_WATCH_ENABLED is not true" };

  const engine = await readRun(supabase, RUN_JOBS.engine);
  if (engine.migrationPending) return { ...summary, migrationPending: true, skipped: "migration 093 is not applied" };
  const lastSuccess = engine.row?.last_success_at ?? null;

  if (opts.skipIfRecent && succeededRecently(lastSuccess, now)) {
    const { data: pending, error } = await supabase.from("threat_eval_jobs").select("id").eq("status", "pending").limit(1);
    if (!error && (pending ?? []).length === 0) return { ...summary, skipped: `another run succeeded at ${lastSuccess}` };
  }

  const threats = await loadPublishedSnapshots(supabase);
  summary.threats = threats.length;
  const owners = new Map((await loadEligibleOwners(supabase)).map((o) => [o.ownerId, o]));
  log(`Threat Watch: ${threats.length} published threat(s), ${owners.size} eligible account(s), last success ${lastSuccess ?? "never"}.`);

  if (opts.dryRun) {
    // Evaluate every account, write nothing.
    for (const owner of owners.values()) {
      try {
        const r = await evaluateOwner(supabase, owner, threats, now, { dryRun: true });
        summary.owners.push(r);
        for (const n of r.sourceNotes) summary.warnings.push(`${owner.ownerId}: ${n}`);
      } catch (err) {
        summary.errors.push(`${owner.ownerId}: ${(err as Error).message}`);
      }
    }
    return summary;
  }

  const startErr = await recordRun(supabase, RUN_JOBS.engine, { startedAt: nowIso });
  if (startErr) summary.errors.push(startErr);

  // ---- 1. Catch-up ----
  const since = catchUpSince(lastSuccess, now);
  const jobs: EvalJobInput[] = [];
  // Keyed by this run, not the window: after a failed run the window doesn't
  // move, and a change made since must still queue a fresh job.
  for (const ownerId of await changedOwners(supabase, since)) if (owners.has(ownerId)) jobs.push({ kind: "owner", owner: ownerId, input: `run:${nowIso}` });
  for (const v of await versionsSince(supabase, since)) jobs.push({ kind: "threat_version", threatId: v.threat_id, catalogueVersion: v.version });
  const sweep = await readRun(supabase, RUN_JOBS.fullSweep);
  const sweepDue = fullSweepDue(sweep.row?.last_success_at ?? null, now);
  if (sweepDue) for (const ownerId of owners.keys()) jobs.push({ kind: "owner", owner: ownerId, input: `sweep:${nowIso.slice(0, 13)}` });
  const queued = await enqueueEvalJobs(supabase, jobs);
  if (!queued.ok) summary.errors.push(queued.error);
  summary.queued = jobs.length;
  log(`Queued ${jobs.length} job(s) for changes since ${since}${sweepDue ? ", including the daily full sweep" : ""}.`);

  // ---- 2. Drain ----
  const worker = opts.worker ?? `threat-watch-${process.pid}`;
  const maxJobs = opts.maxJobs ?? 2000;
  let processed = 0;
  // One account queued by several triggers (a scan, the sweep, a new version) is evaluated once.
  const evaluated = new Set<string>();
  while (processed < maxJobs) {
    let claimed: EvalJob[];
    try {
      claimed = await claimEvalJobs(supabase, worker, Math.min(20, maxJobs - processed));
    } catch (err) {
      summary.errors.push((err as Error).message);
      break;
    }
    if (claimed.length === 0) break;
    for (const job of claimed) {
      processed++;
      let failure: string | null = null;
      try {
        if (job.kind === "threat_version") {
          const fan = await enqueueEvalJobs(
            supabase,
            [...owners.keys()].map((ownerId) => ({ kind: "owner" as const, owner: ownerId, input: `v:${job.threat_id}:${job.catalogue_version}` }))
          );
          if (!fan.ok) failure = fan.error;
        } else if (job.owner && owners.has(job.owner) && !evaluated.has(job.owner)) {
          const r = await evaluateOwner(supabase, owners.get(job.owner)!, threats, now);
          evaluated.add(job.owner);
          summary.owners.push(r);
          for (const n of r.sourceNotes) summary.warnings.push(`${job.owner}: ${n}`);
        }
        // An owner no longer on a paid plan: nothing to do, the job is done.
      } catch (err) {
        failure = (err as Error).message;
      }
      const finishErr = await finishEvalJob(supabase, job, failure, new Date().toISOString());
      if (finishErr) summary.errors.push(finishErr);
      if (failure) {
        summary.jobsFailed++;
        summary.errors.push(`job ${job.id} (${job.kind}${job.owner ? ` ${job.owner}` : ""}): ${failure}`);
      } else summary.jobsDone++;
    }
  }

  // ---- 3. Watermark ----
  if (summary.errors.length === 0) {
    // The run's start, not its end: anything that changed while it ran is caught next time.
    const err = await recordRun(supabase, RUN_JOBS.engine, { succeededAt: nowIso, error: null });
    if (err) summary.errors.push(err);
    if (sweepDue) {
      const sweepErr = await recordRun(supabase, RUN_JOBS.fullSweep, { succeededAt: nowIso });
      if (sweepErr) summary.errors.push(sweepErr);
    }
  } else {
    await recordRun(supabase, RUN_JOBS.engine, { error: summary.errors[0] });
  }
  return summary;
}
