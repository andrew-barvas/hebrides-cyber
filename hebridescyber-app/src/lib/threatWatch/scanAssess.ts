// One scan's Threat Watch view, pure: for a point-in-time snapshot stored with
// the scan (the scan report's Threat Watch section). It reads nothing and
// writes nothing; the hourly engine (runner.ts) stays the only writer of
// threat_exposures.
//
//   const threats = await loadPublishedSnapshots(supabase);   // runner.ts
//   const view = assessScanHost({ host, scanId, scannedAt, results }, threats);
//
// A service scan that failed this time gives no service assets here (there is
// nothing stored to fall back on), so the caller shows `serviceScanFailed` as
// "Couldn't check services", never as "not affected". An error page can't show
// that something isn't there either, so a Not seen from one is Couldn't check:
// the report must not say "nothing matched" while the fix tracker says we
// couldn't look (reconcile.ts).
import { observeHost, type HostScanRow } from "./assets";
import { asFailedCheck, evaluateThreat, type Assessment } from "./engine";
import type { ThreatSnapshot } from "./catalogue";

export type ScanThreatInput = { id: string; slug: string; version: number; snapshot: Pick<ThreatSnapshot, "version" | "rules"> };

export type ScanThreatView = {
  /** Only threats with a rule for what this scan can see (website or service rules). */
  threats: Array<{ threatId: string; slug: string; version: number; assessments: Assessment[] }>;
  serviceScanFailed: boolean;
};

const SCAN_SOURCES = new Set(["web_tech", "service"]);

export function assessScanHost(row: HostScanRow, threats: ScanThreatInput[]): ScanThreatView {
  const observed = observeHost(row);
  const out: ScanThreatView = { threats: [], serviceScanFailed: observed.serviceScanFailed.length > 0 };
  for (const t of threats) {
    if (!t.snapshot.rules.some((r) => SCAN_SOURCES.has(r.source))) continue;
    out.threats.push({ threatId: t.id, slug: t.slug, version: t.version, assessments: evaluateThreat(t.snapshot, observed.assets).map(asFailedCheck) });
  }
  return out;
}
