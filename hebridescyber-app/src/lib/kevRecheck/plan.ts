// E-79 decisions — pure, so each rule is testable without a database: which
// matches get a recheck, what the recheck scan runs, when a recheck is
// overdue, and when an account's alert for a CVE is ready to send.
import type { ExtendedToolName, ScanProfile } from "../scanProfiles";
import { EXPOSURE_TOOLS } from "../scanProfiles";

/** A queued recheck not settled this long after it was asked for is alerted on the last scan. */
export const RECHECK_TIMEOUT_HOURS = 12;
/** A send claimed this long ago without being stamped is assumed dead and released. */
export const CLAIM_STALE_MINUTES = 30;
/** Unsent alerts older than this are no longer retried. */
export const ALERT_RETRY_DAYS = 7;

/** Tools a recheck needs: the port scan and the service banner/version read. */
const RECHECK_TOOLS: ReadonlySet<ExtendedToolName> = new Set<ExtendedToolName>(["networkExposure", "nmap"]);

/**
 * The scan a KEV recheck runs: the non-intrusive `exposure` profile with every
 * tool but the port and service-version checks switched off. The worker runs
 * it with versionRecheck.ts, which adds only a read of the versions the website
 * shows: not the base passive suite, no payloads, no template scanning.
 */
export function recheckScanConfig(): { profile: ScanProfile; toolOverrides: Partial<Record<ExtendedToolName, boolean>> } {
  const toolOverrides: Partial<Record<ExtendedToolName, boolean>> = {};
  for (const tool of EXPOSURE_TOOLS) toolOverrides[tool] = RECHECK_TOOLS.has(tool);
  return { profile: "exposure", toolOverrides };
}

export type RecheckStatus = "queued" | "confirmed" | "cleared" | "unverified";

export type LedgerState = { recheck_status: RecheckStatus | null; notified_at: string | null; rechecked_at: string | null };

/**
 * Does this match need a recheck queued? Yes for a first match. Never for one
 * already in the flow, or alerted before rechecks existed. A host cleared on
 * recheck is queued again only if a newer scan shows it affected again.
 */
export function needsRecheck(row: LedgerState | null, match: { scannedAt: string }): boolean {
  if (!row) return true;
  if (row.recheck_status === null) return row.notified_at === null;
  if (row.recheck_status !== "cleared") return false;
  const cleared = Date.parse(row.rechecked_at ?? "");
  const scanned = Date.parse(match.scannedAt);
  return Number.isFinite(cleared) && Number.isFinite(scanned) && scanned > cleared;
}

export function isRecheckOverdue(recheck: { requested_at: string }, now: Date): boolean {
  const at = Date.parse(recheck.requested_at);
  if (!Number.isFinite(at)) return true;
  return now.getTime() - at >= RECHECK_TIMEOUT_HOURS * 3600_000;
}

export type AlertDecision = { send: true; hosts: string[] } | { send: false; reason: "waiting" | "all_cleared" | "nothing_rechecked" };

/**
 * One alert per account per CVE: sent once none of the account's hosts for
 * the CVE is still being rechecked, naming every host still affected or that
 * could not be rechecked. Nothing is sent when every host was fixed in time.
 */
export function alertDecision(rows: Array<{ target_host: string; recheck_status: RecheckStatus | null }>): AlertDecision {
  const inFlow = rows.filter((r) => r.recheck_status !== null);
  if (inFlow.length === 0) return { send: false, reason: "nothing_rechecked" };
  if (inFlow.some((r) => r.recheck_status === "queued")) return { send: false, reason: "waiting" };
  const hosts = [...new Set(inFlow.filter((r) => r.recheck_status === "confirmed" || r.recheck_status === "unverified").map((r) => r.target_host))];
  return hosts.length > 0 ? { send: true, hosts } : { send: false, reason: "all_cleared" };
}
