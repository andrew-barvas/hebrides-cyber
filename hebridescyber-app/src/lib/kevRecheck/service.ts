// E-79 KEV-speed rechecks — the I/O half (migration 098). The pure rules are
// plan.ts and match.ts.
//
//   queueKevRechecks      the 6-hourly emerging-threat run records a website or
//                         service match and queues one same-day recheck of the
//                         host (a scan_jobs row on the narrowed, non-intrusive
//                         exposure config), instead of alerting on old evidence.
//   settleRecheckForJob   the scan worker, after a recheck job ends: re-match the
//                         fresh result (confirmed / cleared / unverified), then
//                         send the account's alert for each CVE once it's ready.
//   sendKevAlertIfReady   exactly one alert per (account, CVE): claimed with a
//                         conditional update on kev_alerts, so two senders can
//                         never both send; stamped only after a channel delivered.
//   sweepKevRechecks      the 6-hourly safety net: settles finished jobs the
//                         worker didn't, alerts on the last scan for rechecks
//                         that failed or are overdue ("couldn't check" is never
//                         "clean"), and retries undelivered alerts.
//
// Every read and write uses the service role. Before migration 098 queueing
// reports migrationPending (the caller then alerts the old way) and the sweep
// and worker hook do nothing.
import { isOffLimits } from "../assetRegister/ownershipState";
import { siteMark } from "../assetRegister/ownershipStore";
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { chunk, readAllRows } from "../pagedRead";
import { loadScanEvidence } from "../scanEvidence";
import { deliver, ledgerRow, type AlertItem, type OwnerContext } from "../emergingThreatAlerts";
import type { EvidenceTier, KevAddition, MatchReason, VersionRange } from "../emergingThreats";
import { recheckVerdict, type RecheckVerdict, type StoredResults } from "./match";
import { ALERT_RETRY_DAYS, CLAIM_STALE_MINUTES, RECHECK_TIMEOUT_HOURS, alertDecision, isRecheckOverdue, needsRecheck, type RecheckStatus } from "./plan";

/** A website or service match from the emerging-threat run, with what a recheck re-evaluates. */
export type SiteMatch = AlertItem & { tech: string; ranges: VersionRange[] };

type DbError = { code?: string; message: string } | null;
const UNIQUE_VIOLATION = "23505";
const SWEEP_LIMIT = 200;

// ---- Queueing --------------------------------------------------------------------------

export type QueueOutcome = { queued: number; recorded: number; errors: string[]; migrationPending: boolean };

type SavedRow = { id: string; target_host: string; cve_id: string; notified_at: string | null; recheck_status: RecheckStatus | null; rechecked_at: string | null };

export async function queueKevRechecks(supabase: SupabaseClient, ownerId: string, matches: SiteMatch[], now: Date): Promise<QueueOutcome> {
  const out: QueueOutcome = { queued: 0, recorded: 0, errors: [], migrationPending: false };
  if (matches.length === 0) return out;

  const { data: saved, error } = await supabase
    .from("emerging_threat_alerts")
    .upsert(
      matches.map((m) => ({ ...ledgerRow(ownerId, m), match_tech: m.tech, match_reason: m.match.reason, match_ranges: m.ranges })),
      { onConflict: "owner,target_host,cve_id" }
    )
    .select("id, target_host, cve_id, notified_at, recheck_status, rechecked_at");
  if (error) {
    if (isMissingSchemaError(error)) out.migrationPending = true;
    else out.errors.push(`owner ${ownerId}: could not record matches: ${error.message}`);
    return out;
  }
  const rows = (saved ?? []) as SavedRow[];
  out.recorded = rows.length;

  // The alert ledger row exists from the start, carrying CISA's entry, so the
  // worker can write the alert later without re-reading the KEV feed.
  const byCve = new Map(matches.map((m) => [m.kev.cveId, m.kev]));
  const { error: kevError } = await supabase.from("kev_alerts").upsert(
    [...byCve.values()].map((k) => ({ owner: ownerId, cve_id: k.cveId, vulnerability_name: k.vulnerabilityName, kev_date_added: k.dateAdded, ransomware: k.ransomware })),
    { onConflict: "owner,cve_id", ignoreDuplicates: true }
  );
  if (kevError) out.errors.push(`owner ${ownerId}: could not record the KEV alert ledger: ${kevError.message}`);

  const matchFor = new Map(matches.map((m) => [`${m.host}|${m.kev.cveId}`, m]));
  const hosts = new Map<string, { rowIds: string[]; scanId: string | null }>();
  for (const row of rows) {
    const m = matchFor.get(`${row.target_host}|${row.cve_id}`);
    if (!m || !needsRecheck(row, m)) continue;
    const h = hosts.get(row.target_host) ?? { rowIds: [], scanId: m.scanId };
    h.rowIds.push(row.id);
    hosts.set(row.target_host, h);
  }

  for (const [host, h] of hosts) {
    const queued = await queueHost(supabase, ownerId, host, h.scanId);
    if (!queued.ok) {
      if (!queued.offLimits) out.errors.push(`owner ${ownerId}: could not queue a recheck of ${host}: ${queued.error}`);
      // Couldn't recheck: alerted on the last scan by the sweep later this run.
      await supabase.from("emerging_threat_alerts").update({ recheck_status: "unverified", rechecked_at: now.toISOString() }).in("id", h.rowIds);
      continue;
    }
    if (queued.created) out.queued++;
    const { error: linkError } = await supabase.from("emerging_threat_alerts").update({ recheck_id: queued.recheckId, recheck_status: "queued" }).in("id", h.rowIds);
    if (linkError) out.errors.push(`owner ${ownerId}: queued a recheck of ${host} but could not link it: ${linkError.message}`);
  }
  return out;
}

/** offLimits: the customer said not to test the site, so not queuing it is right and not an error. */
type Queued = { ok: true; recheckId: string; created: boolean } | { ok: false; error: string; offLimits?: true };

async function openRecheck(supabase: SupabaseClient, ownerId: string, host: string): Promise<{ id: string } | null> {
  const { data } = await supabase
    .from("exposure_rechecks")
    .select("id")
    .eq("owner", ownerId)
    .eq("target_host", host)
    .eq("reason", "kev")
    .eq("status", "queued")
    .maybeSingle();
  return (data as { id: string } | null) ?? null;
}

async function queueHost(supabase: SupabaseClient, ownerId: string, host: string, scanId: string | null): Promise<Queued> {
  const existing = await openRecheck(supabase, ownerId, host);
  if (existing) return { ok: true, recheckId: existing.id, created: false };

  const { data: scan } = scanId ? await supabase.from("scans").select("target_url").eq("id", scanId).maybeSingle() : { data: null };
  const targetUrl = (scan as { target_url?: string } | null)?.target_url;
  if (!targetUrl) return { ok: false, error: "its scan has no target URL" };
  const mark = await siteMark(supabase, ownerId, targetUrl);
  if (mark === "error") return { ok: false, error: "could not read whether the site may be tested" };
  if (isOffLimits(mark)) return { ok: false, error: "marked as not to be tested", offLimits: true };

  // The worker re-checks SSRF and domain ownership before it runs this, so a
  // recheck never leaves the customer's verified scope.
  const { data: job, error: jobError } = await supabase.from("scan_jobs").insert({ owner: ownerId, target_url: targetUrl, scan_profile: "exposure" }).select("id").single();
  const jobId = (job as { id?: string } | null)?.id;
  if (jobError || !jobId) return { ok: false, error: `could not queue the scan job${jobError ? `: ${jobError.message}` : ""}` };

  const { data: rc, error: rcError } = await supabase
    .from("exposure_rechecks")
    .insert({ owner: ownerId, target_url: targetUrl, target_host: host, reason: "kev", scan_job_id: jobId })
    .select("id")
    .single();
  const rcId = (rc as { id?: string } | null)?.id;
  if (rcId && !rcError) return { ok: true, recheckId: rcId, created: true };

  // Not ours: drop the job we just queued.
  await supabase.from("scan_jobs").delete().eq("id", jobId);
  if ((rcError as DbError)?.code === UNIQUE_VIOLATION) {
    // An overlapping run queued this host first: join its recheck.
    const other = await openRecheck(supabase, ownerId, host);
    if (other) return { ok: true, recheckId: other.id, created: false };
  }
  return { ok: false, error: `could not record the recheck${rcError ? `: ${rcError.message}` : ""}` };
}

/**
 * The recheck a scan job runs, or null for an ordinary job (and before
 * migration 098). A recheck that has already timed out still counts: its job
 * can run later, and must not pass for the site's own scan. Throws when the
 * table can't be read, for the same reason.
 */
export async function findRecheckForJob(supabase: SupabaseClient, jobId: string): Promise<{ id: string; reason: string } | null> {
  const { data, error } = await supabase.from("exposure_rechecks").select("id, reason").eq("scan_job_id", jobId).maybeSingle();
  if (error) {
    if (isMissingSchemaError(error)) return null;
    throw new Error(`Could not read KEV rechecks: ${error.message}`);
  }
  if (!data) return null;
  const r = data as { id: string; reason: string };
  return { id: r.id, reason: r.reason };
}

/** Records which scan a recheck ran, before it runs: from then on that scan is left out of scan history and scheduling (recheckRuns.ts). */
export async function linkRecheckScan(supabase: SupabaseClient, recheckId: string, scanId: string): Promise<void> {
  const { error } = await supabase.from("exposure_rechecks").update({ scan_id: scanId }).eq("id", recheckId);
  if (error) throw new Error(`Could not link the KEV recheck to its scan: ${error.message}`);
}

// ---- Settling --------------------------------------------------------------------------

type RecheckRow = { id: string; owner: string; target_host: string; status: string; reason: string; scan_job_id: string | null; requested_at?: string };

export type SettleOutcome = { recheckId: string; confirmed: number; cleared: number; unverified: number; alertsSent: number; errors: string[] };

export type SendOptions = { now: Date; siteUrl: string };

/**
 * Settles the recheck a finished scan job ran: null when the job isn't a
 * recheck (or isn't finished yet). Called by the worker after every job, and
 * by the sweep.
 */
export async function settleRecheckForJob(supabase: SupabaseClient, jobId: string, opts: SendOptions): Promise<SettleOutcome | null> {
  const { data: rcData, error } = await supabase
    .from("exposure_rechecks")
    .select("id, owner, target_host, status, reason, scan_job_id")
    .eq("scan_job_id", jobId)
    .maybeSingle();
  const recheck = rcData as RecheckRow | null;
  if (error || !recheck || recheck.status !== "queued") return null;

  const { data: jobData, error: jobError } = await supabase.from("scan_jobs").select("status, scan_id, last_error").eq("id", jobId).maybeSingle();
  if (jobError) {
    // Left open for the 6-hourly sweep: settling it now would throw away a result that may say the site is fine.
    console.error(`[kev-recheck] recheck ${recheck.id}: could not read its job: ${jobError.message}`);
    return null;
  }
  const job = jobData as { status: string; scan_id: string | null; last_error: string | null } | null;
  if (job && job.status !== "completed" && job.status !== "failed") return null;
  if (!job || job.status === "failed" || !job.scan_id) {
    return finishRecheck(supabase, recheck, { failed: job?.last_error || "the recheck scan did not run" }, opts);
  }
  let results: StoredResults;
  try {
    results = (await loadScanEvidence<NonNullable<StoredResults>>(supabase, [job.scan_id])).get(job.scan_id) ?? null;
  } catch (err) {
    // Left open: the 6-hourly sweep tries again, and gives up as "couldn't check".
    console.error(`[kev-recheck] recheck ${recheck.id}: could not read its result: ${(err as Error).message}`);
    return null;
  }
  return finishRecheck(supabase, recheck, { scanId: job.scan_id, results }, opts);
}

type LedgerMatchRow = { id: string; cve_id: string; target_host: string; match_tech: string | null; match_ranges: VersionRange[] | null };

async function finishRecheck(
  supabase: SupabaseClient,
  recheck: RecheckRow,
  result: { scanId: string; results: StoredResults } | { failed: string },
  opts: SendOptions
): Promise<SettleOutcome> {
  const out: SettleOutcome = { recheckId: recheck.id, confirmed: 0, cleared: 0, unverified: 0, alertsSent: 0, errors: [] };
  const at = opts.now.toISOString();
  const { data, error } = await supabase.from("emerging_threat_alerts").select("id, cve_id, target_host, match_tech, match_ranges").eq("recheck_id", recheck.id);
  if (error) {
    out.errors.push(`recheck ${recheck.id}: could not read its matches: ${error.message}`);
    return out;
  }
  const rows = (data ?? []) as LedgerMatchRow[];

  for (const row of rows) {
    const verdict: RecheckVerdict = "failed" in result ? { status: "unverified", note: result.failed } : recheckVerdict(result.results, row.match_tech ?? "", row.match_ranges);
    const update: Record<string, unknown> = { recheck_status: verdict.status, rechecked_at: at };
    if (verdict.status === "confirmed") {
      Object.assign(update, {
        confidence: verdict.tier,
        match_reason: verdict.reason,
        product: verdict.product,
        detected_version: verdict.detectedVersion,
        scan_id: "scanId" in result ? result.scanId : null,
        cleared_at: null,
      });
      out.confirmed++;
    } else if (verdict.status === "cleared") {
      update.cleared_at = at;
      out.cleared++;
    } else {
      out.unverified++;
    }
    const { error: upError } = await supabase.from("emerging_threat_alerts").update(update).eq("id", row.id);
    if (upError) out.errors.push(`recheck ${recheck.id}: could not record the verdict for ${row.cve_id}: ${upError.message}`);
  }

  const { error: rcError } = await supabase
    .from("exposure_rechecks")
    .update(
      "failed" in result
        ? { status: "failed", completed_at: at, note: result.failed.slice(0, 500) }
        : { status: "completed", completed_at: at, scan_id: result.scanId }
    )
    .eq("id", recheck.id);
  if (rcError) out.errors.push(`recheck ${recheck.id}: could not mark it settled: ${rcError.message}`);

  if (recheck.reason === "kev") {
    for (const cveId of new Set(rows.map((r) => r.cve_id))) {
      const sent = await sendKevAlertIfReady(supabase, recheck.owner, cveId, opts);
      out.errors.push(...sent.errors);
      if (sent.outcome === "sent") out.alertsSent++;
    }
  }
  return out;
}

// ---- The one alert per account per CVE --------------------------------------------------------

export type SendOutcome = { outcome: "sent" | "waiting" | "not_needed" | "already_claimed" | "failed"; errors: string[] };

type AlertRow = {
  id: string;
  target_host: string;
  recheck_status: RecheckStatus | null;
  confidence: EvidenceTier;
  match_reason: MatchReason | null;
  product: string;
  detected_version: string | null;
  scan_id: string | null;
  rechecked_at: string | null;
  matched_at: string;
};

const ALERT_ROW_COLUMNS = "id, target_host, recheck_status, confidence, match_reason, product, detected_version, scan_id, rechecked_at, matched_at";
const SUB_SELECT = "owner, plan, status, slack_webhook_url, ms_teams_webhook_url";

async function loadOwnerContext(supabase: SupabaseClient, ownerId: string): Promise<OwnerContext> {
  const [sub, user] = await Promise.all([
    supabase.from("subscriptions").select(SUB_SELECT).eq("owner", ownerId).maybeSingle(),
    supabase.from("users").select("is_admin").eq("id", ownerId).maybeSingle(),
  ]);
  const s = sub.data as { plan: string | null; status: string | null; slack_webhook_url: string | null; ms_teams_webhook_url: string | null } | null;
  return {
    ownerId,
    plan: s?.plan ?? null,
    status: s?.status ?? null,
    isAdmin: Boolean((user.data as { is_admin?: boolean } | null)?.is_admin),
    slackWebhookUrl: s?.slack_webhook_url ?? null,
    teamsWebhookUrl: s?.ms_teams_webhook_url ?? null,
  };
}

export async function sendKevAlertIfReady(supabase: SupabaseClient, ownerId: string, cveId: string, opts: SendOptions): Promise<SendOutcome> {
  const errors: string[] = [];
  const read = await readAllRows<AlertRow>(() =>
    supabase.from("emerging_threat_alerts").select(ALERT_ROW_COLUMNS).eq("owner", ownerId).eq("cve_id", cveId).is("kit_item_id", null)
  );
  if (!read.ok) return { outcome: "failed", errors: [`owner ${ownerId}: could not read ${cveId} matches: ${read.error.message}`] };
  const rows = read.rows;
  const decision = alertDecision(rows);
  if (!decision.send) return { outcome: decision.reason === "waiting" ? "waiting" : "not_needed", errors };

  // Exactly one sender wins: the row is claimed only while unclaimed and unsent.
  await supabase.from("kev_alerts").upsert([{ owner: ownerId, cve_id: cveId }], { onConflict: "owner,cve_id", ignoreDuplicates: true });
  const { data: claimed, error: claimError } = await supabase
    .from("kev_alerts")
    .update({ claimed_at: opts.now.toISOString(), hosts: decision.hosts })
    .eq("owner", ownerId)
    .eq("cve_id", cveId)
    .is("notified_at", null)
    .is("claimed_at", null)
    .select("id, vulnerability_name, kev_date_added, ransomware");
  if (claimError) return { outcome: "failed", errors: [`owner ${ownerId}: could not claim the ${cveId} alert: ${claimError.message}`] };
  const claim = ((claimed ?? []) as Array<{ id: string; vulnerability_name: string | null; kev_date_added: string | null; ransomware: boolean | null }>)[0];
  if (!claim) return { outcome: "already_claimed", errors };

  const kev: KevAddition = { cveId, vendorProject: null, product: null, vulnerabilityName: claim.vulnerability_name, dateAdded: claim.kev_date_added ?? opts.now.toISOString().slice(0, 10), ransomware: Boolean(claim.ransomware) };
  const alertRows = rows.filter((r) => decision.hosts.includes(r.target_host) && (r.recheck_status === "confirmed" || r.recheck_status === "unverified"));
  const items: AlertItem[] = alertRows.map((r) => ({
    host: r.target_host,
    scanId: r.scan_id,
    scannedAt: r.recheck_status === "confirmed" ? (r.rechecked_at ?? r.matched_at) : r.matched_at,
    kev,
    match: {
      cveId,
      tech: "",
      product: r.product,
      detectedVersion: r.detected_version,
      packagedBy: null,
      tier: r.confidence,
      reason: r.match_reason ?? (r.confidence === "affected" ? "version_in_range" : "version_unknown"),
    },
    recheck: r.recheck_status === "confirmed" ? "confirmed" : "unverified",
  }));

  const owner = await loadOwnerContext(supabase, ownerId);
  const sent = await deliver(supabase, owner, items, opts.siteUrl);
  errors.push(...sent.errors);
  if (!sent.delivered) {
    // Released, so the sweep retries it.
    await supabase.from("kev_alerts").update({ claimed_at: null }).eq("id", claim.id);
    return { outcome: "failed", errors };
  }
  const at = opts.now.toISOString();
  const { error: stampError } = await supabase.from("kev_alerts").update({ notified_at: at }).eq("id", claim.id);
  if (stampError) errors.push(`owner ${ownerId}: ${cveId} alert delivered but could not be marked as sent: ${stampError.message}`);
  for (const ids of chunk(alertRows.map((r) => r.id))) await supabase.from("emerging_threat_alerts").update({ notified_at: at }).in("id", ids);
  return { outcome: "sent", errors };
}

// ---- The sweep ------------------------------------------------------------------------------

export type SweepSummary = { settled: number; overdue: number; alertsSent: number; migrationPending: boolean; errors: string[] };

export async function sweepKevRechecks(supabase: SupabaseClient, opts: SendOptions): Promise<SweepSummary> {
  const out: SweepSummary = { settled: 0, overdue: 0, alertsSent: 0, migrationPending: false, errors: [] };
  const { data, error } = await supabase
    .from("exposure_rechecks")
    .select("id, owner, target_host, status, reason, scan_job_id, requested_at")
    .eq("status", "queued")
    .eq("reason", "kev")
    .order("requested_at", { ascending: true })
    .limit(SWEEP_LIMIT);
  if (error) {
    if (isMissingSchemaError(error)) out.migrationPending = true;
    else out.errors.push(`could not read queued rechecks: ${error.message}`);
    return out;
  }

  for (const recheck of (data ?? []) as Array<RecheckRow & { requested_at: string }>) {
    const settled = recheck.scan_job_id ? await settleRecheckForJob(supabase, recheck.scan_job_id, opts) : null;
    if (settled) {
      out.settled++;
      out.alertsSent += settled.alertsSent;
      out.errors.push(...settled.errors);
      continue;
    }
    if (recheck.scan_job_id && !isRecheckOverdue(recheck, opts.now)) continue;
    const note = recheck.scan_job_id ? `Not rechecked within ${RECHECK_TIMEOUT_HOURS} hours: alerting on the last scan.` : "Its scan job was removed: alerting on the last scan.";
    const failed = await finishRecheck(supabase, recheck, { failed: note }, opts);
    out.overdue++;
    out.alertsSent += failed.alertsSent;
    out.errors.push(...failed.errors);
  }

  // A sender that died between claiming and stamping: release it.
  const staleBefore = new Date(opts.now.getTime() - CLAIM_STALE_MINUTES * 60_000).toISOString();
  await supabase.from("kev_alerts").update({ claimed_at: null }).is("notified_at", null).lt("claimed_at", staleBefore);

  // Alerts that are ready but undelivered (a failed send, or a host marked
  // unverified when its recheck couldn't be queued).
  const since = new Date(opts.now.getTime() - ALERT_RETRY_DAYS * 24 * 3600_000).toISOString();
  const { data: unsent, error: unsentError } = await supabase
    .from("kev_alerts")
    .select("owner, cve_id")
    .is("notified_at", null)
    .is("claimed_at", null)
    .gte("created_at", since)
    .limit(SWEEP_LIMIT);
  if (unsentError) {
    out.errors.push(`could not read unsent KEV alerts: ${unsentError.message}`);
    return out;
  }
  for (const a of (unsent ?? []) as Array<{ owner: string; cve_id: string }>) {
    const sent = await sendKevAlertIfReady(supabase, a.owner, a.cve_id, opts);
    out.errors.push(...sent.errors);
    if (sent.outcome === "sent") out.alertsSent++;
  }
  return out;
}
