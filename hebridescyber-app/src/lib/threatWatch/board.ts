// The customer threat board (docs/THREAT-WATCH.md §3.1, phase 1).
//
// Cards come from each threat's published snapshot (threat_versions at
// threats.current_version), never from the draft rows a curator may be
// editing. Only the intel the job refreshes (KEV, EPSS, the exploit-code
// signal) is read live from threat_cves. Phase 2 adds "your status": the
// caller's counts from threat_owner_summaries (exposures.ts), with threats that
// affect them pinned to the top.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { readSnapshot, type GuidanceStep, type ThreatSeverity, type ThreatSnapshot, type ThreatSource } from "./catalogue";
import { readMovements } from "./likelihood";
import type { Movement } from "./likelihoodText";
import { CVE_COLUMNS, NOT_MIGRATED, type ThreatCveRow } from "./store";
import { loadYourStatus, type YourStatus } from "./exposures";
import { affectsYou, SOURCE_ASSET_KIND, type AssetKind } from "./reasons";

export { affectsYou };

export type CveIntel = {
  cveId: string;
  /** YYYY-MM-DD, or null when the CVE isn't on CISA's KEV list (or KEV hasn't been read yet). */
  kevDateAdded: string | null;
  kevRansomware: boolean | null;
  epss: number | null;
  epssPercentile: number | null;
  /** How the score has moved lately (likelihood.ts); absent when it hasn't, or we can't tell. */
  epssMoved?: Movement;
  /** yes/no only (§2.1): "unknown" until the intel has been refreshed once. */
  publicExploit: "yes" | "no" | "unknown";
  publicExploitSeenAt: string | null;
  intelRefreshedAt: string | null;
};

export type ThreatCard = {
  slug: string;
  name: string;
  severity: ThreatSeverity;
  summary: string;
  affectedText: string;
  fixText: string;
  mitigationText: string | null;
  blogPath: string | null;
  disclosedAt: string | null;
  /** When the threat first went on the board. */
  publishedAt: string;
  /** When the version shown was published. */
  versionPublishedAt: string;
  version: number;
  cves: CveIntel[];
  guidance: { fix: GuidanceStep[]; afterPatch: GuidanceStep[] };
  sources: ThreatSource[];
  /** The kinds of asset this version's rules can check; empty when it can't be checked automatically yet. */
  checks: AssetKind[];
  /** The caller's counts (phase 2); null until the engine has evaluated their account for this threat. */
  yourStatus?: YourStatus | null;
};

/** A threat row cardsFor can turn into a card. The public advisory loader adds status and retired_at, which pass through untouched. */
export type PublishedRow = { id: string; slug: string; published_at: string | null; current_version: number; status?: string; retired_at?: string | null };

/** Pure: one card from the snapshot and the live intel rows. CVEs keep the snapshot's order. */
export function toCard(row: PublishedRow, snapshot: ThreatSnapshot, cveRows: ThreatCveRow[]): ThreatCard {
  const intel = new Map(cveRows.map((c) => [c.cve_id, c]));
  return {
    slug: row.slug,
    name: snapshot.name,
    severity: snapshot.severity,
    summary: snapshot.summary,
    affectedText: snapshot.affectedText,
    fixText: snapshot.fixText,
    mitigationText: snapshot.mitigationText,
    blogPath: snapshot.blogSlug ? `/blog/${snapshot.blogSlug}` : null,
    disclosedAt: snapshot.disclosedAt,
    publishedAt: row.published_at ?? snapshot.publishedAt,
    versionPublishedAt: snapshot.publishedAt,
    version: snapshot.version,
    cves: snapshot.cves.map((cveId) => {
      const c = intel.get(cveId);
      const refreshed = c?.intel_refreshed_at ?? null;
      return {
        cveId,
        kevDateAdded: c?.kev_date_added ?? null,
        kevRansomware: c?.kev_ransomware ?? null,
        epss: c?.epss === null || c?.epss === undefined ? null : Number(c.epss),
        epssPercentile: c?.epss_percentile === null || c?.epss_percentile === undefined ? null : Number(c.epss_percentile),
        publicExploit: c?.public_exploit_seen_at ? "yes" : refreshed ? "no" : "unknown",
        publicExploitSeenAt: c?.public_exploit_seen_at ?? null,
        intelRefreshedAt: refreshed,
      };
    }),
    guidance: snapshot.guidance,
    sources: snapshot.sources,
    checks: [...new Set((Array.isArray(snapshot.rules) ? snapshot.rules : []).map((r) => SOURCE_ASSET_KIND[r.source]).filter(Boolean))],
  };
}

export type BoardResult = { ok: true; threats: ThreatCard[] } | { ok: false; status: 500 | 503; error: string };

export async function cardsFor(supabase: SupabaseClient, rows: PublishedRow[], ownerId: string | null): Promise<BoardResult> {
  if (rows.length === 0) return { ok: true, threats: [] };
  const ids = rows.map((r) => r.id);
  const [versions, cves] = await Promise.all([
    supabase.from("threat_versions").select("threat_id, version, snapshot").in("threat_id", ids),
    supabase.from("threat_cves").select(`threat_id, ${CVE_COLUMNS}`).in("threat_id", ids),
  ]);
  const failed = versions.error ?? cves.error;
  if (failed) return isMissingSchemaError(failed) ? { ok: false, status: 503, error: NOT_MIGRATED } : { ok: false, status: 500, error: failed.message };

  const snapshotFor = new Map<string, unknown>();
  for (const v of (versions.data ?? []) as Array<{ threat_id: string; version: number; snapshot: unknown }>) snapshotFor.set(`${v.threat_id}:${v.version}`, v.snapshot);
  const cvesFor = new Map<string, ThreatCveRow[]>();
  for (const c of (cves.data ?? []) as Array<ThreatCveRow & { threat_id: string }>) cvesFor.set(c.threat_id, [...(cvesFor.get(c.threat_id) ?? []), c]);

  const threats: ThreatCard[] = [];
  for (const row of rows) {
    // A published threat whose snapshot can't be read is left off rather than shown from the draft.
    const snapshot = readSnapshot(snapshotFor.get(`${row.id}:${row.current_version}`));
    if (snapshot) threats.push(toCard(row, snapshot, cvesFor.get(row.id) ?? []));
  }
  const moved = await readMovements(supabase, new Map(threats.flatMap((t) => t.cves.map((c) => [c.cveId, c.epss] as const))));
  for (const c of threats.flatMap((t) => t.cves)) {
    const m = moved.get(c.cveId);
    if (m) c.epssMoved = m;
  }
  if (ownerId) {
    const status = await loadYourStatus(supabase, ownerId, rows.map((r) => r.id));
    if (!status.ok) return { ok: false, status: 500, error: status.error };
    const idBySlug = new Map(rows.map((r) => [r.slug, r.id]));
    for (const t of threats) t.yourStatus = status.byThreat.get(idBySlug.get(t.slug) ?? "") ?? null;
    // "Affects you" cards first; newest first within each group (a stable sort keeps the order).
    threats.sort((a, b) => Number(affectsYou(b)) - Number(affectsYou(a)));
  }
  return { ok: true, threats };
}

const PUBLISHED_COLUMNS = "id, slug, published_at, current_version";

/** Every published threat, newest first; with ownerId, the caller's status on each and theirs pinned first. */
export async function loadBoard(supabase: SupabaseClient, ownerId: string | null = null): Promise<BoardResult> {
  const { data, error } = await supabase.from("threats").select(PUBLISHED_COLUMNS).eq("status", "published").order("published_at", { ascending: false }).limit(100);
  if (error) return isMissingSchemaError(error) ? { ok: false, status: 503, error: NOT_MIGRATED } : { ok: false, status: 500, error: error.message };
  return cardsFor(supabase, (data ?? []) as PublishedRow[], ownerId);
}

/** One published threat by slug; null when there is no such published threat (drafts and retired ones included). */
export async function loadPublishedThreat(
  supabase: SupabaseClient,
  slug: string,
  ownerId: string | null = null
): Promise<{ ok: true; threat: ThreatCard | null; threatId: string | null } | { ok: false; status: 500 | 503; error: string }> {
  const { data, error } = await supabase.from("threats").select(PUBLISHED_COLUMNS).eq("slug", slug).eq("status", "published").maybeSingle();
  if (error) return isMissingSchemaError(error) ? { ok: false, status: 503, error: NOT_MIGRATED } : { ok: false, status: 500, error: error.message };
  if (!data) return { ok: true, threat: null, threatId: null };
  const cards = await cardsFor(supabase, [data as PublishedRow], ownerId);
  if (!cards.ok) return cards;
  const threat = cards.threats[0] ?? null;
  return { ok: true, threat, threatId: threat ? (data as PublishedRow).id : null };
}
