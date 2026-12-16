// The scan report's Threat Watch section (docs/THREAT-WATCH.md §5.6): what one
// scan saw, tested against the published threats when the scan finished, and
// stored with the scan as `results.threat_watch`. Pure, so the dashboard, the
// PDF and the API all read and word it the same way.
//
// - buildScanThreatWatch(): the stored snapshot, from assessScanHost()'s view.
// - readScanThreatWatch(): reads a stored value back, or null for an older
//   scan that has none. Never trusts the shape.
// - describeScanAsset(): one asset's verdict in plain words (reasons.ts).
// - toApiThreatWatch(): the snake_case block GET /api/v1/scans/{id} and the
//   scan-completed webhook carry.
//
// It is a point-in-time record, so an old report keeps saying what was true
// when it ran. The live board ("Am I affected?") stays the source of truth for
// what is open now, and the hourly engine stays the only writer of
// threat_exposures. A match is never a finding: the same CVE can already be a
// finding from the scan's own CVE checks, so this neither adds findings nor
// changes the score. It cross-references them instead.
//
// Only types are imported from the engine side: assets.ts needs node:crypto,
// and this module is also bundled into the scan page.
import type { ScanThreatView } from "./scanAssess";
import type { ThreatSeverity } from "./catalogue";
import {
  ASSET_KIND_LABELS,
  CONFIDENCE_LABELS,
  NOT_SEEN_CAVEAT,
  VERDICT_LABELS,
  confidenceText,
  isReason,
  reasonText,
  type AssetKind,
  type Confidence,
  type Reason,
  type Verdict,
} from "./reasons";

export const SCAN_THREAT_WATCH_SCHEMA = 1;

/**
 * - checked: the scan was tested against every published threat with a
 *   website or service rule.
 * - error: the catalogue couldn't be read, or the plan couldn't be checked.
 *   Never shown as "nothing matched".
 * - off: Threat Watch is switched off (THREAT_WATCH_ENABLED, or the board's
 *   kill switch). The section is left out.
 * - not_on_plan: the account's plan doesn't include per-host answers.
 */
export const SCAN_THREAT_WATCH_STATUSES = ["checked", "error", "off", "not_on_plan"] as const;
export type ScanThreatWatchStatus = (typeof SCAN_THREAT_WATCH_STATUSES)[number];

/** The most threats and assets per threat kept with a scan. */
export const MAX_SCAN_THREATS = 50;
export const MAX_ASSETS_PER_THREAT = 20;

export type ScanThreatAsset = {
  kind: AssetKind;
  key: string;
  verdict: Verdict;
  confidence: Confidence;
  reason: Reason;
  product: string | null;
  version: string | null;
  packagedBy: string | null;
  note: string | null;
  feature: string | null;
};

export type ScanThreatItem = {
  threatId: string;
  slug: string;
  version: number;
  name: string;
  severity: ThreatSeverity;
  cves: string[];
  /** One of its CVEs is in CISA's KEV catalogue; null when that couldn't be read. */
  kev: boolean | null;
  /** The strongest verdict across its assets. */
  verdict: Verdict;
  assets: ScanThreatAsset[];
};

export type ScanThreatWatch = {
  schema: typeof SCAN_THREAT_WATCH_SCHEMA;
  status: ScanThreatWatchStatus;
  evaluatedAt: string;
  /** Published threats this scan could be tested against (website or service rules). */
  threatsChecked: number;
  /** The scan's service detection failed: its services are Couldn't check. */
  serviceScanFailed: boolean;
  /** Threats with an Exposed, Possibly exposed or Couldn't check answer. Not seen is counted, not listed. */
  items: ScanThreatItem[];
  /** True when more than MAX_SCAN_THREATS matched. */
  truncated: boolean;
};

export type ScanThreatMeta = { name: string; severity: ThreatSeverity; cves: string[] };

const VERDICT_RANK: Record<Verdict, number> = { exposed: 0, possibly_exposed: 1, error: 2, not_seen: 3 };
const SEVERITY_RANK: Record<ThreatSeverity, number> = { critical: 0, high: 1, medium: 2 };
const SEVERITIES: readonly ThreatSeverity[] = ["critical", "high", "medium"];
const ASSET_KINDS: readonly AssetKind[] = ["web_host", "service", "device", "kit_item"];
const VERDICTS: readonly Verdict[] = ["exposed", "possibly_exposed", "not_seen", "error"];
const CONFIDENCES: readonly Confidence[] = ["high", "medium", "low"];

const str = (v: unknown): string | null => (typeof v === "string" && v ? v : null);

/** A snapshot with nothing in it, for the off, not-on-plan and error states. */
export function emptyScanThreatWatch(status: ScanThreatWatchStatus, evaluatedAt: string): ScanThreatWatch {
  return { schema: SCAN_THREAT_WATCH_SCHEMA, status, evaluatedAt, threatsChecked: 0, serviceScanFailed: false, items: [], truncated: false };
}

/**
 * The stored snapshot. `meta` gives each threat's name, severity and CVEs (from
 * its published snapshot); `kev` says which threats have a CVE in KEV (absent
 * = unknown). Threats whose every answer is Not seen are counted, not listed.
 */
export function buildScanThreatWatch(
  view: ScanThreatView,
  meta: Map<string, ScanThreatMeta>,
  kev: Map<string, boolean> | null,
  evaluatedAt: string
): ScanThreatWatch {
  const items: ScanThreatItem[] = [];
  for (const t of view.threats) {
    const m = meta.get(t.threatId);
    if (!m) continue;
    const listed = t.assessments.filter((a) => a.verdict !== "not_seen");
    if (listed.length === 0) continue;
    const assets = listed
      .map((a): ScanThreatAsset => {
        const o = a.evidence?.observed ?? {};
        return {
          kind: a.assetKind,
          key: a.assetKey,
          verdict: a.verdict,
          confidence: a.confidence,
          reason: a.reason,
          product: str(o.product),
          version: str(o.version),
          packagedBy: str(o.packagedBy),
          note: str(o.note),
          feature: str(o.condition) ?? str(o.feature),
        };
      })
      .sort((a, b) => VERDICT_RANK[a.verdict] - VERDICT_RANK[b.verdict] || a.key.localeCompare(b.key))
      .slice(0, MAX_ASSETS_PER_THREAT);
    items.push({
      threatId: t.threatId,
      slug: t.slug,
      version: t.version,
      name: m.name,
      severity: m.severity,
      cves: m.cves,
      kev: kev ? (kev.get(t.threatId) ?? false) : null,
      verdict: assets[0].verdict,
      assets,
    });
  }
  items.sort(
    (a, b) => VERDICT_RANK[a.verdict] - VERDICT_RANK[b.verdict] || SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] || a.name.localeCompare(b.name)
  );
  return {
    schema: SCAN_THREAT_WATCH_SCHEMA,
    status: "checked",
    evaluatedAt,
    threatsChecked: view.threats.length,
    serviceScanFailed: view.serviceScanFailed,
    items: items.slice(0, MAX_SCAN_THREATS),
    truncated: items.length > MAX_SCAN_THREATS,
  };
}

const oneOf = <T extends string>(list: readonly T[], v: unknown): v is T => typeof v === "string" && (list as readonly string[]).includes(v);

function readAsset(v: unknown): ScanThreatAsset | null {
  if (!v || typeof v !== "object") return null;
  const a = v as Record<string, unknown>;
  if (!oneOf(ASSET_KINDS, a.kind) || !oneOf(VERDICTS, a.verdict) || !oneOf(CONFIDENCES, a.confidence) || !isReason(a.reason)) return null;
  const key = str(a.key);
  if (!key) return null;
  return {
    kind: a.kind,
    key,
    verdict: a.verdict,
    confidence: a.confidence,
    reason: a.reason,
    product: str(a.product),
    version: str(a.version),
    packagedBy: str(a.packagedBy),
    note: str(a.note),
    feature: str(a.feature),
  };
}

function readItem(v: unknown): ScanThreatItem | null {
  if (!v || typeof v !== "object") return null;
  const t = v as Record<string, unknown>;
  const threatId = str(t.threatId);
  const slug = str(t.slug);
  const name = str(t.name);
  if (!threatId || !slug || !name || !oneOf(SEVERITIES, t.severity) || !oneOf(VERDICTS, t.verdict)) return null;
  const assets = (Array.isArray(t.assets) ? t.assets : []).map(readAsset).filter((a): a is ScanThreatAsset => a !== null);
  if (assets.length === 0) return null;
  return {
    threatId,
    slug,
    version: typeof t.version === "number" ? t.version : 0,
    name,
    severity: t.severity,
    cves: (Array.isArray(t.cves) ? t.cves : []).filter((c): c is string => typeof c === "string"),
    kev: typeof t.kev === "boolean" ? t.kev : null,
    verdict: t.verdict,
    assets,
  };
}

/** A stored `results.threat_watch`, or null when there is none or it can't be read (scans before this). */
export function readScanThreatWatch(value: unknown): ScanThreatWatch | null {
  if (!value || typeof value !== "object") return null;
  const v = value as Record<string, unknown>;
  if (v.schema !== SCAN_THREAT_WATCH_SCHEMA || !oneOf(SCAN_THREAT_WATCH_STATUSES, v.status)) return null;
  const evaluatedAt = str(v.evaluatedAt);
  if (!evaluatedAt) return null;
  return {
    schema: SCAN_THREAT_WATCH_SCHEMA,
    status: v.status,
    evaluatedAt,
    threatsChecked: typeof v.threatsChecked === "number" && v.threatsChecked >= 0 ? v.threatsChecked : 0,
    serviceScanFailed: v.serviceScanFailed === true,
    items: (Array.isArray(v.items) ? v.items : []).map(readItem).filter((i): i is ScanThreatItem => i !== null),
    truncated: v.truncated === true,
  };
}

export type ScanAssetWords = {
  kindLabel: string;
  verdictLabel: string;
  confidenceLabel: string;
  reasonText: string;
  confidenceText: string;
};

/** One asset's answer in plain words, the same words the live board uses. */
export function describeScanAsset(a: ScanThreatAsset): ScanAssetWords {
  const source = a.kind === "service" ? "service" : a.kind === "kit_item" ? "kit" : a.kind === "device" ? "agent" : "web";
  return {
    kindLabel: ASSET_KIND_LABELS[a.kind],
    verdictLabel: VERDICT_LABELS[a.verdict],
    confidenceLabel: CONFIDENCE_LABELS[a.confidence],
    reasonText: reasonText(a.reason, { product: a.product, version: a.version, packagedBy: a.packagedBy, note: a.note, feature: a.feature }),
    confidenceText: a.verdict === "error" ? "We couldn't read the evidence this time." : confidenceText(a.confidence, source),
  };
}

/** What the section says when nothing matched: never "safe". */
export const SCAN_NOTHING_MATCHED = `No published Threat Watch threats matched what this scan saw. ${NOT_SEEN_CAVEAT}`;
export const SCAN_SERVICES_UNCHECKED = "Couldn't check services: this scan's service detection didn't finish, so threats that depend on open services weren't tested against them.";

/** checkIds of this scan's findings that share a CVE with the threat. */
export function relatedFindingIds(item: Pick<ScanThreatItem, "cves">, findings: Array<{ checkId?: string; cveIds?: string[] }>): string[] {
  if (item.cves.length === 0) return [];
  const cves = new Set(item.cves.map((c) => c.toUpperCase()));
  const out = new Set<string>();
  for (const f of findings) {
    if (!f.checkId || !f.cveIds) continue;
    if (f.cveIds.some((c) => cves.has(c.toUpperCase()))) out.add(f.checkId);
  }
  return [...out].sort();
}

export type ApiThreatWatch = {
  status: ScanThreatWatchStatus;
  evaluated_at: string;
  threats_checked: number;
  service_scan_failed: boolean;
  truncated: boolean;
  items: Array<{
    slug: string;
    name: string;
    severity: ThreatSeverity;
    cve_ids: string[];
    kev: boolean | null;
    verdict: Verdict;
    url: string;
    related_finding_check_ids: string[];
    assets: Array<{ kind: AssetKind; key: string; verdict: Verdict; confidence: Confidence; reason: Reason; reason_text: string; product: string | null; version: string | null }>;
  }>;
};

/** The API and webhook block. `siteUrl` is the www origin (rule 27). */
export function toApiThreatWatch(tw: ScanThreatWatch, findings: Array<{ checkId?: string; cveIds?: string[] }>, siteUrl: string): ApiThreatWatch {
  return {
    status: tw.status,
    evaluated_at: tw.evaluatedAt,
    threats_checked: tw.threatsChecked,
    service_scan_failed: tw.serviceScanFailed,
    truncated: tw.truncated,
    items: tw.items.map((i) => ({
      slug: i.slug,
      name: i.name,
      severity: i.severity,
      cve_ids: i.cves,
      kev: i.kev,
      verdict: i.verdict,
      url: `${siteUrl.replace(/\/+$/, "")}/dashboard/threats/${encodeURIComponent(i.slug)}`,
      related_finding_check_ids: relatedFindingIds(i, findings),
      assets: i.assets.map((a) => ({
        kind: a.kind,
        key: a.key,
        verdict: a.verdict,
        confidence: a.confidence,
        reason: a.reason,
        reason_text: describeScanAsset(a).reasonText,
        product: a.product,
        version: a.version,
      })),
    })),
  };
}
