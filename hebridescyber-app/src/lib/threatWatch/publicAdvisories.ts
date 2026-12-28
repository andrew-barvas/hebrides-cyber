// Public threat advisories (docs/superpowers/specs/2026-12-19-public-threat-advisories-design.md).
//
// Every published Threat Watch threat is public at /threats/<slug>, and
// retired ones stay up with a banner. This is the one server-side reader for
// the pages, the RSS feed, the sitemap and the daily brief. It goes through
// the service role because RLS lets only signed-in users read threats. No
// anon policy is added, so the anon key still can't read the catalogue or its
// match rules.
//
// What never leaves the server: the snapshot's rules, safe checks and change
// note, exposure data and the caller's status, and who wrote or published it.
// cardsFor reads the snapshot (toCard needs its rules to work out `checks`),
// and toPublicAdvisory copies the public fields by name, never by spreading
// the card.
//
// Gated by THREAT_WATCH_ENABLED and the threat_watch.public_pages kill switch.
// An unreadable switch table counts as off. Results are cached in process for
// five minutes to keep reads down under a spike (Supabase Free).
import type { SupabaseClient } from "@supabase/supabase-js";
import { cardsFor, type PublishedRow, type ThreatCard } from "./board";
import { readSnapshot } from "./catalogue";
import { changeLog, type ChangeLogEntry, type LoggedVersion } from "./changeLog";
import { readThreatSwitches, threatWatchEnabled } from "./config";

export const PUBLIC_PAGES_SWITCH = "threat_watch.public_pages";

export type PublicAdvisory = Omit<ThreatCard, "yourStatus" | "blogPath"> & {
  status: "published" | "retired";
  retiredAt: string | null;
  /** What changed and when, on one advisory's own page. Null when it couldn't be read; absent in lists. */
  changeLog?: ChangeLogEntry[] | null;
};

export type AdvisoriesResult<T> = { ok: true; value: T } | { ok: false; error: string };

/** A threat first published in a window: what the feed and the daily brief announce. */
export type AdvisoryLink = { slug: string; name: string; summary: string; firstPublishedAt: string };

const SLUG = /^[a-z0-9][a-z0-9-]{1,79}$/;
const COLUMNS = "id, slug, published_at, current_version, status, retired_at";
const LIST_LIMIT = 100;
export const CACHE_TTL_MS = 5 * 60_000;

const cache = new Map<string, { at: number; value: unknown }>();

/** Tests only: forget every cached result. */
export function clearAdvisoryCache(): void {
  cache.clear();
}

/** Tests only: how many results are cached. */
export function advisoryCacheSize(): number {
  return cache.size;
}

/** One result per key for CACHE_TTL_MS. Shared with publicVulns.ts. */
export async function cached<T>(key: string, load: () => Promise<AdvisoriesResult<T>>): Promise<AdvisoriesResult<T>> {
  const hit = cache.get(key);
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return hit.value as AdvisoriesResult<T>;
  const result = await load();
  // A failure is never cached, so the next view tries again. Nor is "not found": the advisory must show as
  // soon as it is published, and made-up slugs mustn't fill the map. Expired entries go whenever one is added,
  // so keys that change on every request (the feed's rolling window) can't grow the map without limit.
  if (result.ok && result.value !== null) {
    const now = Date.now();
    for (const [k, v] of cache) if (now - v.at >= CACHE_TTL_MS) cache.delete(k);
    cache.set(key, { at: now, value: result });
  }
  return result;
}

/** The public fields of a card, copied by name. */
export function toPublicAdvisory(card: ThreatCard, status: "published" | "retired", retiredAt: string | null): PublicAdvisory {
  return {
    slug: card.slug,
    name: card.name,
    severity: card.severity,
    summary: card.summary,
    affectedText: card.affectedText,
    fixText: card.fixText,
    mitigationText: card.mitigationText,
    disclosedAt: card.disclosedAt,
    publishedAt: card.publishedAt,
    versionPublishedAt: card.versionPublishedAt,
    version: card.version,
    cves: card.cves.map((c) => ({
      cveId: c.cveId,
      kevDateAdded: c.kevDateAdded,
      kevRansomware: c.kevRansomware,
      epss: c.epss,
      epssPercentile: c.epssPercentile,
      ...(c.epssMoved ? { epssMoved: { from: c.epssMoved.from, since: c.epssMoved.since } } : {}),
      publicExploit: c.publicExploit,
      publicExploitSeenAt: c.publicExploitSeenAt,
      intelRefreshedAt: c.intelRefreshedAt,
    })),
    guidance: {
      fix: card.guidance.fix.map((g) => ({ text: g.text, linkUrl: g.linkUrl })),
      afterPatch: card.guidance.afterPatch.map((g) => ({ text: g.text, linkUrl: g.linkUrl })),
    },
    sources: card.sources.map((s) => ({ ...s })),
    checks: [...card.checks],
    status,
    retiredAt,
  };
}

/** True only when THREAT_WATCH_ENABLED is "true" and the public-pages switch is readable and on. */
export async function publicAdvisoriesEnabled(supabase: SupabaseClient, env: Record<string, string | undefined> = process.env): Promise<boolean> {
  if (!threatWatchEnabled(env)) return false;
  const off = await readThreatSwitches(supabase);
  return off !== null && !off.has(PUBLIC_PAGES_SWITCH);
}

async function advisoriesFor(supabase: SupabaseClient, rows: PublishedRow[]): Promise<AdvisoriesResult<PublicAdvisory[]>> {
  const cards = await cardsFor(supabase, rows, null);
  if (!cards.ok) return { ok: false, error: cards.error };
  const rowBySlug = new Map(rows.map((r) => [r.slug, r]));
  return {
    ok: true,
    value: cards.threats.map((card) => {
      const r = rowBySlug.get(card.slug);
      const retired = r?.status === "retired";
      return toPublicAdvisory(card, retired ? "retired" : "published", retired ? (r?.retired_at ?? null) : null);
    }),
  };
}

const byDesc = (a: string | null, b: string | null) => (b ?? "").localeCompare(a ?? "");

/** Published advisories, newest version first, then retired ones, most recently retired first. */
export function listPublicAdvisories(supabase: SupabaseClient): Promise<AdvisoriesResult<PublicAdvisory[]>> {
  return cached("list", async () => {
    const { data, error } = await supabase.from("threats").select(COLUMNS).in("status", ["published", "retired"]).order("published_at", { ascending: false }).limit(LIST_LIMIT);
    if (error) return { ok: false, error: error.message };
    const result = await advisoriesFor(supabase, (data ?? []) as PublishedRow[]);
    if (!result.ok) return result;
    const published = result.value.filter((a) => a.status === "published").sort((a, b) => byDesc(a.versionPublishedAt, b.versionPublishedAt));
    const retired = result.value.filter((a) => a.status === "retired").sort((a, b) => byDesc(a.retiredAt, b.retiredAt));
    return { ok: true, value: [...published, ...retired] };
  });
}

/** Every published version's effect, in fixed sentences. Null when any version can't be read: a log with a hole would mislead. */
async function readChangeLog(supabase: SupabaseClient, row: PublishedRow, advisory: PublicAdvisory): Promise<ChangeLogEntry[] | null> {
  const { data, error } = await supabase.from("threat_versions").select("version, published_at, snapshot").eq("threat_id", row.id).order("version", { ascending: true }).limit(LIST_LIMIT);
  if (error || !data || data.length === 0 || data.length === LIST_LIMIT) return null;
  const versions: LoggedVersion[] = [];
  for (const v of data as Array<{ version: number; published_at: string; snapshot: unknown }>) {
    // A publish that failed half way can leave a version nobody was shown.
    if (v.version > row.current_version) continue;
    const snapshot = readSnapshot(v.snapshot);
    if (!snapshot) return null;
    versions.push({ publishedAt: v.published_at, snapshot });
  }
  return changeLog(versions, advisory.cves, advisory.retiredAt);
}

/** One advisory by slug: null for a malformed slug (no query), a draft, or no such threat. */
export async function loadPublicAdvisory(supabase: SupabaseClient, slug: string): Promise<AdvisoriesResult<PublicAdvisory | null>> {
  if (!SLUG.test(slug)) return { ok: true, value: null };
  return cached(`slug:${slug}`, async () => {
    const { data, error } = await supabase.from("threats").select(COLUMNS).eq("slug", slug).in("status", ["published", "retired"]).maybeSingle();
    if (error) return { ok: false, error: error.message };
    if (!data) return { ok: true, value: null };
    const result = await advisoriesFor(supabase, [data as PublishedRow]);
    if (!result.ok) return result;
    const advisory = result.value[0];
    if (!advisory) return { ok: true, value: null };
    return { ok: true, value: { ...advisory, changeLog: await readChangeLog(supabase, data as PublishedRow, advisory) } };
  });
}

/**
 * Published threats first published in [fromIso, toIso). Keyed on threats.published_at (first publish),
 * so a re-publish is never announced again; retired threats are left out.
 */
export function listAdvisoriesFirstPublishedBetween(supabase: SupabaseClient, fromIso: string, toIso: string): Promise<AdvisoriesResult<AdvisoryLink[]>> {
  return cached(`between:${fromIso}:${toIso}`, async () => {
    const { data, error } = await supabase
      .from("threats")
      .select(COLUMNS)
      .eq("status", "published")
      .gte("published_at", fromIso)
      .lt("published_at", toIso)
      .order("published_at", { ascending: true })
      .limit(LIST_LIMIT);
    if (error) return { ok: false, error: error.message };
    const rows = (data ?? []) as PublishedRow[];
    const result = await advisoriesFor(supabase, rows);
    if (!result.ok) return result;
    const firstBySlug = new Map(rows.map((r) => [r.slug, r.published_at]));
    return {
      ok: true,
      value: result.value.map((a) => ({ slug: a.slug, name: a.name, summary: a.summary, firstPublishedAt: firstBySlug.get(a.slug) ?? a.publishedAt })),
    };
  });
}
