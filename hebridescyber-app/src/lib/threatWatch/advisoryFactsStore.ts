// Reads and writes threat_advisory_facts (migration 102, docs/THREAT-WATCH.md
// §20.10). Service-role only: the vendor-advisory job writes, and the admin
// threat routes read. Never call this from a customer route: the public pages
// have their own reader, publicVulns.ts.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import type { AdvisoryFactRow } from "./advisoryFacts";
import type { AdvisoryCandidate } from "./advisoryFeeds";

const CHUNK = 200;
const COLUMNS =
  "cve_id, feed, title, advisory_url, advisory_title, product, signal, score, vector, exploited, publicly_disclosed, exploitability, cwes, affected, affected_total, fixes, disclosed_at, revised_at, retrieved_at";

/** Pure: one row per CVE and feed. When two advisories from one feed name the same CVE, the later revision wins. */
export function factRows(candidates: AdvisoryCandidate[], now: Date): AdvisoryFactRow[] {
  const rows = new Map<string, AdvisoryFactRow>();
  for (const c of candidates) {
    if (!c.cveId) continue; // an NCSC alert that names no CVE
    const key = `${c.cveId}|${c.feed}`;
    const earlier = rows.get(key);
    if (earlier && (earlier.revised_at ?? "") >= (c.facts.revisedAt ?? "")) continue;
    rows.set(key, {
      cve_id: c.cveId,
      feed: c.feed,
      title: c.title.slice(0, 200) || null,
      advisory_url: c.source.url,
      advisory_title: c.source.title,
      product: c.product,
      signal: c.signal,
      score: c.score,
      vector: c.facts.vector,
      exploited: c.exploited,
      publicly_disclosed: c.facts.publiclyDisclosed,
      exploitability: c.facts.exploitability,
      cwes: c.facts.cwes,
      affected: c.facts.affected,
      affected_total: c.facts.affectedTotal,
      fixes: c.facts.fixes,
      disclosed_at: c.disclosedAt,
      revised_at: c.facts.revisedAt,
      retrieved_at: now.toISOString(),
    });
  }
  return [...rows.values()];
}

export type StoreFactsResult = { stored: number; migrationPending: boolean; error: string | null };

/** Adds or refreshes the facts. Before migration 102 it does nothing and says so. */
export async function storeAdvisoryFacts(supabase: SupabaseClient, candidates: AdvisoryCandidate[], now: Date): Promise<StoreFactsResult> {
  const rows = factRows(candidates, now);
  let stored = 0;
  for (let i = 0; i < rows.length; i += CHUNK) {
    const chunk = rows.slice(i, i + CHUNK);
    const { error } = await supabase.from("threat_advisory_facts").upsert(chunk, { onConflict: "cve_id,feed" });
    if (error) {
      if (isMissingSchemaError(error)) return { stored, migrationPending: true, error: null };
      return { stored, migrationPending: false, error: `could not store the advisory details: ${error.message}` };
    }
    stored += chunk.length;
  }
  return { stored, migrationPending: false, error: null };
}

/** `note` says why facts are missing (not migrated, or a failed read), so the tab never shows a failure as "nothing known". */
export type LoadedFacts<T> = { rows: T[]; note: string | null };

async function load<T>(supabase: SupabaseClient, columns: string, cveIds: string[]): Promise<LoadedFacts<T>> {
  const ids = [...new Set(cveIds)];
  const rows: T[] = [];
  for (let i = 0; i < ids.length; i += CHUNK) {
    const { data, error } = await supabase.from("threat_advisory_facts").select(columns).in("cve_id", ids.slice(i, i + CHUNK)).order("feed", { ascending: true });
    if (error) {
      const note = isMissingSchemaError(error) ? "Migration 102 (advisory details) hasn't been applied yet." : `The advisory details couldn't be read: ${error.message}`;
      return { rows: [], note };
    }
    rows.push(...((data ?? []) as unknown as T[]));
  }
  return { rows, note: null };
}

/** Postgres numerics can arrive as strings. */
const withNumber = <T extends { score: number | null }>(r: T): T => ({ ...r, score: r.score === null ? null : Number(r.score) });

export async function loadAdvisoryFacts(supabase: SupabaseClient, cveIds: string[]): Promise<LoadedFacts<AdvisoryFactRow>> {
  const loaded = await load<AdvisoryFactRow>(supabase, COLUMNS, cveIds);
  return { ...loaded, rows: loaded.rows.map(withNumber) };
}

export type ListFact = Pick<AdvisoryFactRow, "cve_id" | "feed" | "score" | "exploited">;

/** Just what the admin list shows. */
export async function loadListFacts(supabase: SupabaseClient, cveIds: string[]): Promise<LoadedFacts<ListFact>> {
  const loaded = await load<ListFact>(supabase, "cve_id, feed, score, exploited", cveIds);
  return { ...loaded, rows: loaded.rows.map(withNumber) };
}
