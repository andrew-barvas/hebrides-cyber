// Reads one scan's report for the account that owns it: GET /api/v1/scans/{id}
// and the assistant's latest_scan (src/lib/assistant) both use it.
import type { SupabaseClient } from "@supabase/supabase-js";
import { loadTriageIndexForTarget } from "./findingTriage";
import { buildScanReport, findPreviousFindings, pendingScanReport, type ScanReport, type ScanResultRow, type ScanRow } from "./scanReport";

export type LoadedScanReport =
  | { ok: true; report: ScanReport }
  | { ok: false; status: 403 | 404; error: string }
  /** `error` is safe to send (undefined for the usual words); `cause` is for our logs. */
  | { ok: false; status: 500; error: string | undefined; cause: { message: string; code?: string } };

export async function loadScanReport(sb: SupabaseClient, ownerId: string, scanId: string): Promise<LoadedScanReport> {
  const { data: scan, error: scanError } = await sb.from("scans").select("id, owner, target_url, status, created_at").eq("id", scanId).maybeSingle<ScanRow>();
  if (scanError) return { ok: false, status: 500, error: undefined, cause: scanError };
  if (!scan) return { ok: false, status: 404, error: "Scan not found" };
  if (scan.owner !== ownerId) return { ok: false, status: 403, error: "Forbidden" };

  const { data: result, error: resultError } = await sb
    .from("scan_results")
    .select("results, summary, score, created_at")
    .eq("scan_id", scanId)
    .order("created_at", { ascending: false })
    .limit(1)
    .maybeSingle<ScanResultRow>();
  if (resultError) return { ok: false, status: 500, error: undefined, cause: resultError };
  if (!result) {
    // A CI check passes on "completed" with no findings, so never say that of
    // a scan whose results we don't have.
    if (scan.status === "completed") {
      return { ok: false, status: 500, error: "This scan's results couldn't be read. Try again.", cause: { message: `completed scan ${scanId} has no results` } };
    }
    return { ok: true, report: pendingScanReport(scan) };
  }

  const [previous, triage] = await Promise.all([
    // Null means "can't tell what is new", which is what a failed read leaves us with.
    findPreviousFindings(sb, scan.owner, scan.id, scan.target_url, scan.created_at).catch(() => null),
    loadTriageIndexForTarget(sb, scan.owner, scan.target_url),
  ]);
  return { ok: true, report: buildScanReport(scan, result, previous, triage.index) };
}
