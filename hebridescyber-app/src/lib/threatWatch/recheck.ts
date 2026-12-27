// "Check it's fixed" (docs/THREAT-WATCH.md §3.4, §5.5): one asset, checked
// again now. A request queues one scan_jobs row for the asset's site; the
// queue worker reads the versions safeChecks.ts allows and nothing else
// (versionRecheck.ts); then the engine re-evaluates the account and the result
// lands on the exposure and in its history.
//
// The recheck never decides anything itself. Only the engine's positive fix
// evidence moves an exposure to Fixed (confirmed), and a scan that failed,
// ran without the tool it needed or couldn't read the version ends as
// Couldn't check (rule 7).
//
// Devices and office kit can't be scanned from here: the device agent reports
// once a day, and kit versions are typed in by the customer. recheckKind()
// says which, and the UI explains what to do instead.
//
// E-79 (same-day KEV rechecks) has its own table and triggers; this shares its
// approach, the exposure profile narrowed to version reads, and the
// scheduled-scans `skip_enqueue` input that runs a queued job on a worker with
// the port tools.
import { refusalText } from "../assetRegister/ownershipStore";
import { randomUUID } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "../audit";
import { isMissingSchemaError } from "../dbErrors";
import { loadScanEvidence } from "../scanEvidence";
import { latestScanPerHost, type ScanCandidate } from "../emergingThreats";
import { loadEligibleOwners } from "../emergingThreatAlerts";
import { triggerOnDemandWorkflow, triggerPortToolsWorkflow } from "../onDemandScanTrigger";
import { isDomainVerified, validateNoSsrf } from "../ownership";
import { checkRateLimit } from "../rateLimit";
import { readThreatSwitches } from "./config";
import type { StoredScanResults } from "./assets";
import type { AssetKind, Verdict } from "./reasons";
import { evaluateOwner, loadPublishedSnapshots } from "./runner";
import { checksForAsset, needsPortTools, RECHECKABLE_KINDS, SAFE_CHECKS } from "./safeChecks";
import { SETTLED_STATUSES, type ExposureStatus } from "./transitions";

const HOUR_MS = 60 * 60 * 1000;
/** One recheck per asset per hour, ten per account per hour (§5.5). */
export const ASSET_LIMIT = { max: 1, windowSeconds: 3600 };
export const ACCOUNT_LIMIT = { max: 10, windowSeconds: 3600 };
/** A recheck still open this long after it was asked for is given up on: the daily scan run has had its turn. */
export const RECHECK_TIMEOUT_HOURS = 26;

export type RecheckOutcome = "fixed" | "still_affected" | "not_seen" | "couldnt_check";

export const OUTCOME_LABELS: Record<RecheckOutcome, string> = {
  fixed: "Confirmed fixed",
  still_affected: "Still affected",
  not_seen: "No longer seen, not confirmed fixed",
  couldnt_check: "Couldn't check",
};

export type RecheckKind = "scan" | "agent" | "kit";
export const recheckKind = (kind: AssetKind): RecheckKind => (RECHECKABLE_KINDS.has(kind) ? "scan" : kind === "device" ? "agent" : "kit");

export type RecheckRow = {
  id: string;
  owner: string;
  exposure_id: string;
  asset_id: string;
  requested_by: string | null;
  requested_at: string;
  checks: string[];
  scan_job_id: string;
  scan_id: string | null;
  status: "queued" | "settled";
  outcome: RecheckOutcome | null;
  note: string | null;
  settled_at: string | null;
};
export const RECHECK_COLUMNS = "id, owner, exposure_id, asset_id, requested_by, requested_at, checks, scan_job_id, scan_id, status, outcome, note, settled_at";

export type RecheckFailure = { ok: false; status: 400 | 404 | 409 | 429 | 500 | 503; error: string; code?: string; retryAfterSeconds?: number };
export type RecheckRequest = { ok: true; recheck: { id: string; status: "queued"; requestedAt: string }; message: string } | RecheckFailure;

export type RecheckDeps = {
  isDomainVerified: typeof isDomainVerified;
  validateNoSsrf: typeof validateNoSsrf;
  checkRateLimit: typeof checkRateLimit;
  dispatchWeb: () => Promise<boolean>;
  dispatchPortTools: () => Promise<boolean>;
};
const realDeps: RecheckDeps = { isDomainVerified, validateNoSsrf, checkRateLimit, dispatchWeb: triggerOnDemandWorkflow, dispatchPortTools: triggerPortToolsWorkflow };

/** The host an asset lives on: "www.example.com" or "www.example.com:443/tcp". */
export const hostOfAssetKey = (key: string) => key.replace(/:\d+\/[a-z]+$/, "");

async function targetUrlFor(supabase: SupabaseClient, ownerId: string, host: string): Promise<{ ok: true; url: string } | { ok: false; error: string }> {
  const { data, error } = await supabase.from("scans").select("id, target_url, created_at").eq("owner", ownerId).eq("status", "completed").order("created_at", { ascending: false }).limit(200);
  if (error) return { ok: false, error: error.message };
  const latest = latestScanPerHost((data ?? []) as ScanCandidate[]).get(host) as { target_url?: string } | undefined;
  return { ok: true, url: latest?.target_url ?? `https://${host}` };
}

const failed = (status: RecheckFailure["status"], error: string, code?: string): RecheckFailure => ({ ok: false, status, error, ...(code ? { code } : {}) });
const hostOfUrl = (url: string): string => {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return "";
  }
};

const NOT_READY = "Rechecks aren't available on this server yet.";

export async function requestRecheck(
  supabase: SupabaseClient,
  args: {
    ownerId: string;
    /** Null when nobody asked: the ticket poll, after a tracker said a ticket was resolved (threatTickets.ts). */
    actorId: string | null;
    exposureId: string;
    now?: Date;
    deps?: Partial<RecheckDeps>;
    /** What asked, for the history and the audit log when there is no person. */
    source?: string;
  }
): Promise<RecheckRequest> {
  const now = args.now ?? new Date();
  const nowIso = now.toISOString();
  const deps = { ...realDeps, ...args.deps };

  const { data, error } = await supabase.from("threat_exposures").select("id, threat_id, asset_id, status").eq("id", args.exposureId).eq("owner", args.ownerId).maybeSingle();
  if (error) return isMissingSchemaError(error) ? failed(503, NOT_READY) : failed(500, error.message);
  const exposure = data as { id: string; threat_id: string; asset_id: string; status: ExposureStatus | null } | null;
  if (!exposure) return failed(404, "Exposure not found");
  if (exposure.status === null || SETTLED_STATUSES.has(exposure.status)) return failed(409, "There's nothing open to check on this asset.", "nothing_open");

  const { data: assetData, error: assetError } = await supabase.from("threat_assets").select("id, kind, asset_key, label").eq("id", exposure.asset_id).eq("owner", args.ownerId).maybeSingle();
  if (assetError) return failed(500, assetError.message);
  const asset = assetData as { id: string; kind: AssetKind; asset_key: string; label: string } | null;
  if (!asset) return failed(404, "Exposure not found");
  const checks = checksForAsset(asset.kind).map((c) => c.key);
  if (checks.length === 0) {
    return failed(
      409,
      asset.kind === "device"
        ? "We can't scan a device from here. The agent on it reports once a day, and we check again when it does."
        : "We can't scan office kit from here. Update its version under Kit Watch, and we check again within a few hours.",
      "not_scannable"
    );
  }

  const off = await readThreatSwitches(supabase);
  if (off === null || off.has("threat_watch.safe_checks")) return failed(503, "Rechecks are paused for a moment. Try again later.", "paused");

  const host = hostOfAssetKey(asset.asset_key);
  const target = await targetUrlFor(supabase, args.ownerId, host);
  if (!target.ok) return failed(500, target.error);
  if (!(await deps.isDomainVerified(supabase, args.ownerId, target.url))) return failed(409, await refusalText(supabase, args.ownerId, target.url, `We can only check sites you've verified. Verify ${host} under Assets first.`), "domain_not_verified");
  try {
    await deps.validateNoSsrf(target.url);
  } catch {
    return failed(409, `We can't reach ${host} on the public internet, so we can't check it.`, "not_reachable");
  }

  // An open recheck is answered before the limits, so asking twice doesn't use one up.
  const { data: open, error: openError } = await supabase.from("threat_rechecks").select("id").eq("asset_id", asset.id).eq("status", "queued").limit(1);
  if (openError) return isMissingSchemaError(openError) ? failed(503, NOT_READY) : failed(500, openError.message);
  const inProgress = () => failed(409, "We're already checking this asset. The result will show here.", "already_running");
  if (((open ?? []) as unknown[]).length > 0) return inProgress();

  const account = await deps.checkRateLimit(args.ownerId, "threat-recheck", ACCOUNT_LIMIT);
  if (!account.allowed) return { ...failed(429, "You've asked for a lot of rechecks this hour. Try again later.", "rate_limited"), retryAfterSeconds: account.retryAfterSeconds };
  const perAsset = await deps.checkRateLimit(asset.id, "threat-recheck-asset", ASSET_LIMIT);
  if (!perAsset.allowed) return { ...failed(429, "We checked this asset within the last hour. Try again later.", "rate_limited"), retryAfterSeconds: perAsset.retryAfterSeconds };

  // The recheck row goes in first, naming a job id chosen here, so a worker
  // that claims the job always finds its recheck. The job also carries the
  // exposure profile itself, so even then it could only run non-intrusively.
  const jobId = randomUUID();
  const { data: inserted, error: insertError } = await supabase
    .from("threat_rechecks")
    .insert({ owner: args.ownerId, exposure_id: exposure.id, asset_id: asset.id, requested_by: args.actorId, requested_at: nowIso, checks, scan_job_id: jobId, status: "queued" })
    .select(RECHECK_COLUMNS)
    .maybeSingle();
  if (insertError) {
    if (insertError.code === "23505") return inProgress();
    return isMissingSchemaError(insertError) ? failed(503, NOT_READY) : failed(500, insertError.message);
  }
  const recheck = inserted as RecheckRow;
  const { error: jobError } = await supabase.from("scan_jobs").insert({ id: jobId, owner: args.ownerId, target_url: target.url, status: "pending", scan_profile: "exposure" });
  if (jobError) {
    await supabase.from("threat_rechecks").delete().eq("id", recheck.id);
    return failed(500, jobError.message);
  }

  const { error: eventError } = await supabase
    .from("threat_exposure_events")
    .insert({ exposure_id: exposure.id, owner: args.ownerId, actor: args.actorId, at: nowIso, kind: "recheck_requested", from_value: null, to_value: null, detail: { recheck_id: recheck.id, ...(args.source ? { source: args.source } : {}) } });
  if (eventError) console.error(`[threatWatch] recheck ${recheck.id} queued but its history could not be written: ${eventError.message}`);
  await logAuditEvent(supabase, {
    actorId: args.actorId,
    ownerId: args.ownerId,
    action: "threat_exposure.recheck_requested",
    resourceType: "threat_exposure",
    resourceId: exposure.id,
    metadata: { threat_id: exposure.threat_id, recheck_id: recheck.id, checks, ...(args.source ? { source: args.source } : {}) },
  });

  const dispatched = needsPortTools(checks) ? await deps.dispatchPortTools() : await deps.dispatchWeb();
  return {
    ok: true,
    recheck: { id: recheck.id, status: "queued", requestedAt: nowIso },
    message: dispatched ? "We've started the check. It usually takes a few minutes." : "The check is queued. It runs with the next scan run, within a day.",
  };
}

// ---- The worker's side ----------------------------------------------------------------

/** The recheck a claimed job runs, or null for an ordinary job (and before migration 097). */
export async function findThreatRecheckForJob(supabase: SupabaseClient, jobId: string): Promise<RecheckRow | null> {
  const { data, error } = await supabase.from("threat_rechecks").select(RECHECK_COLUMNS).eq("scan_job_id", jobId).maybeSingle();
  if (error) {
    if (isMissingSchemaError(error)) return null;
    throw new Error(`Could not read threat rechecks: ${error.message}`);
  }
  return (data as RecheckRow | null) ?? null;
}

/** Are rechecks switched off? An unreadable switch table counts as off: nothing is scanned that shouldn't be. */
export async function rechecksPaused(supabase: SupabaseClient): Promise<boolean> {
  const off = await readThreatSwitches(supabase);
  return off === null || off.has("threat_watch.safe_checks");
}

/** Did the scan read what these checks exist to read? Null when it did, or why not. */
export function unreadReason(checks: readonly string[], results: StoredScanResults): string | null {
  const kinds = new Set(SAFE_CHECKS.filter((c) => checks.includes(c.key)).map((c) => c.assetKind));
  if (!results || kinds.size === 0) return "The check didn't return a result.";
  if (kinds.has("web_host") && results.fingerprint?.status !== "checked") return "We couldn't load the site to read its versions.";
  if (kinds.has("service") && results.extended?.nmap?.status !== "completed") return "The service check didn't run to the end.";
  return null;
}

/** What the exposure says after the engine looked at the new scan. */
export function outcomeFor(exposure: { verdict: Verdict; status: ExposureStatus | null; check_error: unknown } | null): { outcome: RecheckOutcome; note: string | null } {
  if (!exposure) return { outcome: "couldnt_check", note: "This asset is no longer on your account." };
  if (exposure.status === "verified_fixed") return { outcome: "fixed", note: null };
  if (exposure.verdict === "error" || exposure.check_error) return { outcome: "couldnt_check", note: "We couldn't read the evidence this time." };
  if (exposure.status === "no_longer_seen") return { outcome: "not_seen", note: null };
  return { outcome: "still_affected", note: null };
}

async function settle(supabase: SupabaseClient, recheck: RecheckRow, result: { outcome: RecheckOutcome; note: string | null }, scanId: string | null, now: Date): Promise<boolean> {
  const nowIso = now.toISOString();
  const { data, error } = await supabase
    .from("threat_rechecks")
    .update({ status: "settled", outcome: result.outcome, note: result.note, scan_id: scanId, settled_at: nowIso })
    .eq("id", recheck.id)
    .eq("status", "queued")
    .select("id");
  if (error) throw new Error(`Could not settle recheck ${recheck.id}: ${error.message}`);
  // Someone else settled it first: they wrote the history.
  if (((data ?? []) as unknown[]).length === 0) return false;
  const { error: eventError } = await supabase
    .from("threat_exposure_events")
    .insert({ exposure_id: recheck.exposure_id, owner: recheck.owner, actor: null, at: nowIso, kind: "rechecked", from_value: null, to_value: result.outcome, detail: { recheck_id: recheck.id, ...(result.note ? { note: result.note } : {}) } });
  if (eventError) console.error(`[threatWatch] recheck ${recheck.id} settled but its history could not be written: ${eventError.message}`);
  await logAuditEvent(supabase, {
    actorId: null,
    ownerId: recheck.owner,
    action: "threat_exposure.rechecked",
    resourceType: "threat_exposure",
    resourceId: recheck.exposure_id,
    metadata: { recheck_id: recheck.id, outcome: result.outcome, source: "threat-watch" },
  });
  return true;
}

export type Settled = { recheckId: string; outcome: RecheckOutcome } | null;

/**
 * Settle one recheck if its job has finished (or it has waited too long).
 * Null when it's still running or was settled elsewhere. Throws when the
 * database or the engine failed, leaving it for the next sweep.
 */
export async function settleRecheck(supabase: SupabaseClient, recheck: RecheckRow, now: Date = new Date()): Promise<Settled> {
  if (recheck.status !== "queued") return null;
  const finish = async (result: { outcome: RecheckOutcome; note: string | null }, scanId: string | null): Promise<Settled> =>
    (await settle(supabase, recheck, result, scanId, now)) ? { recheckId: recheck.id, outcome: result.outcome } : null;

  const { data, error } = await supabase.from("scan_jobs").select("id, status, scan_id, target_url").eq("id", recheck.scan_job_id).maybeSingle();
  if (error) throw new Error(`Could not read a recheck's job: ${error.message}`);
  const job = data as { id: string; status: string; scan_id: string | null; target_url: string } | null;
  const overdue = now.getTime() - Date.parse(recheck.requested_at) >= RECHECK_TIMEOUT_HOURS * HOUR_MS;
  if (!job || job.status === "failed") {
    // A job row is written a moment after its recheck: give it that moment.
    if (!job && now.getTime() - Date.parse(recheck.requested_at) < HOUR_MS) return null;
    return finish({ outcome: "couldnt_check", note: "The check didn't finish. Try again later." }, job?.scan_id ?? null);
  }
  if (job.status !== "completed" || !job.scan_id) {
    return overdue ? finish({ outcome: "couldnt_check", note: "The check waited too long to run. Try again." }, job.scan_id) : null;
  }

  const unreadIn = async (scanId: string): Promise<string | null> => {
    const read = await loadScanEvidence<NonNullable<StoredScanResults>>(supabase, [scanId]).catch((err) => {
      throw new Error(`Could not read a recheck's result: ${(err as Error).message}`);
    });
    return unreadReason(recheck.checks, read.get(scanId) ?? null);
  };
  const unread = await unreadIn(job.scan_id);

  // The engine looks at the new evidence either way: a failed read is stamped
  // on the exposure as Couldn't check, and its verdict stands.
  const owner = (await loadEligibleOwners(supabase)).find((o) => o.ownerId === recheck.owner);
  if (!owner) return finish({ outcome: "couldnt_check", note: "Threat Watch isn't active on this account." }, job.scan_id);
  const { scansUsed } = await evaluateOwner(supabase, owner, await loadPublishedSnapshots(supabase), now);
  if (unread) return finish({ outcome: "couldnt_check", note: unread }, job.scan_id);
  // The engine reads each site's newest scan. If another finished after this
  // one, it only answers for this asset if it ran the same checks.
  const used = scansUsed[hostOfUrl(job.target_url)];
  if (used !== job.scan_id && (!used || (await unreadIn(used)))) {
    return finish({ outcome: "couldnt_check", note: "Another scan of this site finished at the same time. Ask again in an hour." }, job.scan_id);
  }

  const { data: after, error: afterError } = await supabase.from("threat_exposures").select("verdict, status, check_error").eq("id", recheck.exposure_id).maybeSingle();
  if (afterError) throw new Error(`Could not read the exposure after a recheck: ${afterError.message}`);
  return finish(outcomeFor(after as { verdict: Verdict; status: ExposureStatus | null; check_error: unknown } | null), job.scan_id);
}

/** Right after the worker ran a job: settle its recheck, if it was one. */
export async function settleThreatRecheckForJob(supabase: SupabaseClient, jobId: string, now: Date = new Date()): Promise<Settled> {
  const recheck = await findThreatRecheckForJob(supabase, jobId);
  return recheck ? settleRecheck(supabase, recheck, now) : null;
}

/** The hourly sweep: settle whatever a worker left behind, and give up on what waited too long. */
export async function sweepRechecks(supabase: SupabaseClient, now: Date): Promise<{ settled: number; errors: string[] }> {
  const out = { settled: 0, errors: [] as string[] };
  const { data, error } = await supabase.from("threat_rechecks").select(RECHECK_COLUMNS).eq("status", "queued").order("requested_at", { ascending: true }).limit(200);
  if (error) return isMissingSchemaError(error) ? out : { ...out, errors: [`Could not read open rechecks: ${error.message}`] };
  for (const recheck of (data ?? []) as RecheckRow[]) {
    try {
      if (await settleRecheck(supabase, recheck, now)) out.settled++;
    } catch (err) {
      out.errors.push((err as Error).message);
    }
  }
  return out;
}
