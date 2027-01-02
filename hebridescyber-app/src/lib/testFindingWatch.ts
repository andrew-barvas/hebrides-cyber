// Watches what a penetration test found after a retest showed it fixed
// (docs/WORK-LIST.md). The customer's own regular scans already look for the
// same check on the same system, so this only reads what they recorded
// (finding_lifecycle). It sends no traffic and starts no scan.
//
// Something a person wrote by hand has no scan check of its own. Our team can name
// the scanner's check for the same weakness (migration 209), and from then on it is
// watched the same way.
//
// Back means the scanner first saw it after the retest. One the scanner never
// stopped reporting (a version number that doesn't show a patch, say) proves
// nothing about the fix, so it stays the scan's own finding. The lifecycle keeps
// the old first-seen date for one that was gone for under a week, so that is the
// scan's finding too. "Not seen" is only ever said with the date of a scan that
// could have seen it.
import type { SupabaseClient } from "@supabase/supabase-js";
import { findingCheckIds } from "./findingConsolidation";
import { canDetectFromResults, hostOf } from "./findingLifecycle";
import { isTriageActive, loadTriageForOwner, triageKey } from "./findingTriage";
import { chunk, readAllRows } from "./pagedRead";
import type { Finding } from "./scanners";

export type FixedFinding = { id: string; engagementId: string; host: string; check_id: string; retestedAt: string | null };
/** `at`: when a scan first saw it after the retest. `seenAt`: when one last did. */
export type Returned = { at: string; seenAt: string };
type Seen = { id: string; target_host: string; check_id: string; first_seen_at: string; last_seen_at: string; resolved_at: string | null };

/** An id we made for something typed in or brought in from another tool. No scan looks for it. */
export const byHand = (checkId: string): boolean => /^(manual|import):/.test(checkId);

type ReportItem = { id: string; host: string; check_id: string; severity: string; outcome: string; retest_status: string; retested_at: string | null };
/** The report items worth watching: the same ones the work list can put back. */
export function fixedItems(items: readonly ReportItem[], engagementId: string): FixedFinding[] {
  return items.filter((i) => i.retest_status === "fixed" && i.outcome === "confirmed" && i.severity !== "info").map((i) => ({ id: i.id, engagementId, host: i.host, check_id: i.check_id, retestedAt: i.retested_at }));
}

/** The scan check that looks for each finding, by finding id. None for one no scan looks for. */
async function checksFor(sb: SupabaseClient, ownerId: string, fixed: readonly FixedFinding[]): Promise<Map<string, string>> {
  const out = new Map(fixed.filter((f) => !byHand(f.check_id)).map((f) => [f.id, f.check_id]));
  const key = (engagementId: string, host: string, checkId: string) => `${engagementId} ${triageKey(host, checkId)}`;
  const hand = new Map(fixed.filter((f) => byHand(f.check_id)).map((f) => [key(f.engagementId, f.host, f.check_id), f.id]));
  for (const ids of chunk([...new Set(fixed.map((f) => f.check_id).filter(byHand))])) {
    const read = await readAllRows<{ id: string; engagement_id: string; host: string; check_id: string; watch_check_id: string | null }>(() =>
      sb.from("engagement_findings").select("id, engagement_id, host, check_id, watch_check_id").eq("owner", ownerId).in("check_id", ids).not("watch_check_id", "is", null)
    );
    if (!read.ok) throw new Error(read.error.message);
    for (const r of read.rows) {
      const id = hand.get(key(r.engagement_id, r.host, r.check_id));
      if (id) out.set(id, r.watch_check_id!);
    }
  }
  return out;
}

/** What the scans have recorded, by system and check. Open unless `resolved_at` is set. */
async function recorded(sb: SupabaseClient, ownerId: string, checkIds: Iterable<string>): Promise<Map<string, Seen>> {
  const seen = new Map<string, Seen>();
  for (const ids of chunk([...new Set(checkIds)])) {
    const read = await readAllRows<Seen>(() => sb.from("finding_lifecycle").select("id, target_host, check_id, first_seen_at, last_seen_at, resolved_at").eq("owner", ownerId).in("check_id", ids));
    if (!read.ok) throw new Error(read.error.message);
    for (const r of read.rows) seen.set(triageKey(r.target_host, r.check_id), r);
  }
  return seen;
}

/** The findings they have settled themselves: a false positive, an accepted risk. */
async function setAside(sb: SupabaseClient, ownerId: string, now: Date): Promise<Set<string>> {
  const triage = await loadTriageForOwner(sb, ownerId);
  if (triage.error) throw new Error(triage.error);
  return new Set(triage.rows.filter((r) => isTriageActive(r, now)).map((r) => triageKey(r.target_host, r.check_id)));
}

const isBack = (row: Seen, f: FixedFinding): boolean => !row.resolved_at && Boolean(f.retestedAt) && Date.parse(row.first_seen_at) > Date.parse(f.retestedAt!);

/** The fixed findings that are back, by finding id. Throws when it couldn't be read. */
export async function findReturned(sb: SupabaseClient, ownerId: string, fixed: readonly FixedFinding[], now: Date = new Date()): Promise<Map<string, Returned>> {
  const out = new Map<string, Returned>();
  const checks = await checksFor(sb, ownerId, fixed);
  const seen = await recorded(sb, ownerId, checks.values());
  const keyOf = (f: FixedFinding) => triageKey(f.host, checks.get(f.id) ?? f.check_id);
  for (const f of fixed) {
    const row = checks.has(f.id) ? seen.get(keyOf(f)) : undefined;
    if (row && isBack(row, f)) out.set(f.id, { at: row.first_seen_at, seenAt: row.last_seen_at });
  }
  if (out.size === 0) return out;
  // Their own decision about the scan's finding settles this one too.
  const settled = await setAside(sb, ownerId, now);
  for (const f of fixed) if (settled.has(keyOf(f))) out.delete(f.id);
  return out;
}

/**
 * Where a fixed finding stands since its retest.
 *   back            a scan first saw it after the retest (`at`)
 *   still_reported  the scan never stopped reporting it
 *   set_aside       the scan reports it, and they have settled that themselves
 *   not_seen        a scan that could have seen it ran after the retest, last on `at`
 *   not_looked      no scan since the retest is known to have been able to see it
 *   unwatched       no scan check looks for it
 *   unknown         too many scans to read, or their results have been deleted
 */
export type WatchState = "back" | "still_reported" | "set_aside" | "not_seen" | "not_looked" | "unwatched" | "unknown";
export type Watch = { state: WatchState; at: string | null };

/** Stored results are large, so this is how many are opened for one system, and for how many systems. */
const RESULTS_A_HOST = 5;
const SCANS_A_HOST = 20;
const MAX_HOSTS = 20;

type Results = Record<string, unknown> & { findings?: Finding[] };

/** Where each fixed finding stands, by finding id. Throws when it couldn't be read. */
export async function watchFixed(sb: SupabaseClient, ownerId: string, fixed: readonly FixedFinding[], now: Date = new Date()): Promise<Map<string, Watch>> {
  const out = new Map<string, Watch>();
  const checks = await checksFor(sb, ownerId, fixed);
  const seen = await recorded(sb, ownerId, checks.values());
  const rowOf = (f: FixedFinding) => seen.get(triageKey(f.host, checks.get(f.id) ?? f.check_id));
  const open = (row: Seen | undefined) => Boolean(row && !row.resolved_at);
  const settled = fixed.some((f) => checks.has(f.id) && open(rowOf(f))) ? await setAside(sb, ownerId, now) : new Set<string>();

  const waiting = new Map<string, FixedFinding[]>();
  for (const f of fixed) {
    const check = checks.get(f.id);
    if (!check) out.set(f.id, { state: "unwatched", at: null });
    else if (!f.retestedAt) out.set(f.id, { state: "unknown", at: null });
    else {
      const key = triageKey(f.host, check);
      const row = rowOf(f);
      if (row && open(row)) out.set(f.id, settled.has(key) ? { state: "set_aside", at: null } : isBack(row, f) ? { state: "back", at: row.first_seen_at } : { state: "still_reported", at: null });
      else waiting.set(f.host.toLowerCase(), [...(waiting.get(f.host.toLowerCase()) ?? []), f]);
    }
  }

  for (const [n, [host, findings]] of [...waiting].entries()) {
    const looked = n < MAX_HOSTS ? await lastLooked(sb, ownerId, host, findings, checks, (f) => rowOf(f)?.last_seen_at ?? null) : null;
    for (const f of findings) out.set(f.id, looked?.get(f.id) ?? { state: "unknown", at: null });
  }
  return out;
}

/** The newest scan of one system since each retest that could have seen the finding, and didn't. */
async function lastLooked(sb: SupabaseClient, ownerId: string, host: string, findings: readonly FixedFinding[], checks: ReadonlyMap<string, string>, lastSeen: (f: FixedFinding) => string | null): Promise<Map<string, Watch>> {
  const out = new Map<string, Watch>();
  const since = findings.map((f) => f.retestedAt!).sort((a, b) => Date.parse(a) - Date.parse(b))[0];
  const { data, error } = await sb.from("scans").select("id, target_url, created_at").eq("owner", ownerId).eq("status", "completed").gt("created_at", since).ilike("target_url", `%${host}%`).order("created_at", { ascending: false }).limit(SCANS_A_HOST);
  if (error) throw new Error(error.message);
  const rows = (data ?? []) as Array<{ id: string; target_url: string; created_at: string }>;
  const scans = rows.filter((s) => hostOf(s.target_url) === host);
  // Not every scan was looked at, so "no scan has looked" can't be said.
  let partly = scans.length > RESULTS_A_HOST || rows.length === SCANS_A_HOST;
  const left = () => findings.filter((f) => !out.has(f.id));
  for (const scan of scans.slice(0, RESULTS_A_HOST)) {
    if (left().length === 0) break;
    const read = await sb.from("scan_results").select("results").eq("scan_id", scan.id).limit(1).maybeSingle();
    if (read.error) throw new Error(read.error.message);
    const results = (read.data as { results: Results | null } | null)?.results;
    if (!results) {
      partly = true;
      continue;
    }
    const canDetect = canDetectFromResults(results);
    const saw = new Set((results.findings ?? []).flatMap(findingCheckIds));
    for (const f of left()) {
      const checkId = checks.get(f.id)!;
      if (Date.parse(scan.created_at) <= Date.parse(f.retestedAt!)) continue;
      // Counted under another tool's name for the same thing: it was seen, whatever the record says.
      if (saw.has(checkId)) out.set(f.id, { state: "unknown", at: null });
      else if (canDetect({ checkId, lastSeenAt: lastSeen(f) })) out.set(f.id, { state: "not_seen", at: scan.created_at });
    }
  }
  for (const f of left()) out.set(f.id, { state: partly ? "unknown" : "not_looked", at: null });
  return out;
}

export type WatchableFinding = { id: string; host: string; title: string; severity: string; watch_check_id: string | null };
export type ScanCheck = { host: string; check_id: string; title: string; last_seen_at: string };

/** What our team can connect: confirmed findings written by hand, and every check a scan has reported on those systems. */
export async function loadWatchChoices(sb: SupabaseClient, engagement: { id: string; owner: string }): Promise<{ findings: WatchableFinding[]; checks: ScanCheck[] }> {
  const read = await readAllRows<WatchableFinding & { check_id: string }>(() => sb.from("engagement_findings").select("id, host, check_id, title, severity, watch_check_id").eq("engagement_id", engagement.id).eq("status", "confirmed"));
  if (!read.ok) throw new Error(read.error.message);
  const findings = read.rows.filter((f) => byHand(f.check_id) && f.severity !== "info").map(({ id, host, title, severity, watch_check_id }) => ({ id, host, title, severity, watch_check_id }));
  const checks: ScanCheck[] = [];
  for (const hosts of chunk([...new Set(findings.map((f) => f.host.toLowerCase()))])) {
    const seen = await readAllRows<{ id: string; target_host: string; check_id: string; title: string; last_seen_at: string }>(() => sb.from("finding_lifecycle").select("id, target_host, check_id, title, last_seen_at").eq("owner", engagement.owner).in("target_host", hosts));
    if (!seen.ok) throw new Error(seen.error.message);
    checks.push(...seen.rows.map((r) => ({ host: r.target_host, check_id: r.check_id, title: r.title, last_seen_at: r.last_seen_at })));
  }
  return { findings, checks: checks.sort((a, b) => a.title.localeCompare(b.title)) };
}
