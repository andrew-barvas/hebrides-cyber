// Takes the scan report's Threat Watch snapshot (scanSnapshot.ts) inside the
// scan worker, right before the result is stored (scanExecution.ts). Server
// only: it reads the published catalogue with the service-role client.
//
// Never throws and never blocks a scan: anything that goes wrong is stored as
// status "error", which the report shows as "Couldn't check", never as
// "nothing matched" (CLAUDE.md rule 7).
import type { SupabaseClient } from "@supabase/supabase-js";
import { planGate } from "../planAccess";
import { hostOf } from "../findingLifecycle";
import type { StoredScanResults } from "./assets";
import { THREAT_EXPOSURES_TIER, readThreatSwitches, threatWatchEnabled } from "./config";
import { loadPublishedSnapshots } from "./runner";
import { assessScanHost } from "./scanAssess";
import { buildScanThreatWatch, emptyScanThreatWatch, type ScanThreatMeta, type ScanThreatWatch } from "./scanSnapshot";

export type ScanSnapshotInput = {
  ownerId: string;
  scanId: string;
  targetUrl: string;
  results: StoredScanResults;
};

/** Which of `threatIds` have a CVE in KEV, or null when threat_cves couldn't be read. */
async function loadKev(supabase: SupabaseClient, threatIds: string[]): Promise<Map<string, boolean> | null> {
  if (threatIds.length === 0) return new Map();
  const { data, error } = await supabase.from("threat_cves").select("threat_id, kev_date_added").in("threat_id", threatIds);
  if (error) return null;
  const out = new Map<string, boolean>();
  for (const row of (data ?? []) as Array<{ threat_id: string; kev_date_added: string | null }>) {
    if (row.kev_date_added) out.set(row.threat_id, true);
  }
  return out;
}

export async function snapshotScanThreatWatch(
  supabase: SupabaseClient,
  input: ScanSnapshotInput,
  opts: { env?: Record<string, string | undefined>; now?: Date } = {}
): Promise<ScanThreatWatch> {
  const evaluatedAt = (opts.now ?? new Date()).toISOString();
  try {
    if (!threatWatchEnabled(opts.env ?? process.env)) return emptyScanThreatWatch("off", evaluatedAt);
    const host = hostOf(input.targetUrl);
    if (!host) return emptyScanThreatWatch("error", evaluatedAt);

    // An unreadable switch table means "on", as for the scan tools' switches.
    const switches = await readThreatSwitches(supabase);
    if (switches?.has("threat_watch.board")) return emptyScanThreatWatch("off", evaluatedAt);

    const gate = await planGate(supabase, input.ownerId, THREAT_EXPOSURES_TIER);
    if (gate === "denied") return emptyScanThreatWatch("not_on_plan", evaluatedAt);
    if (gate === "error") return emptyScanThreatWatch("error", evaluatedAt);

    const threats = await loadPublishedSnapshots(supabase, { kevDates: false });
    const view = assessScanHost({ host, scanId: input.scanId, scannedAt: evaluatedAt, results: input.results }, threats);
    const meta = new Map<string, ScanThreatMeta>(
      threats.map((t) => [t.id, { name: t.snapshot.name, severity: t.snapshot.severity, cves: Array.isArray(t.snapshot.cves) ? t.snapshot.cves : [] }])
    );
    const listed = view.threats.filter((t) => t.assessments.some((a) => a.verdict !== "not_seen")).map((t) => t.threatId);
    const kev = await loadKev(supabase, listed);
    return buildScanThreatWatch(view, meta, kev, evaluatedAt);
  } catch (err) {
    console.error("[threat-watch] scan snapshot failed:", err instanceof Error ? err.message : "unknown error");
    return emptyScanThreatWatch("error", evaluatedAt);
  }
}
