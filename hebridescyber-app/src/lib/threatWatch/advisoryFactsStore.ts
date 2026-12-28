// Reads and writes threat_advisory_facts (migration 102, docs/THREAT-WATCH.md
// §20.10). Service-role only: the vendor-advisory job writes, and the admin
// threat routes read. Never call this from a customer route: the public pages
// have their own reader, publicVulns.ts.
import { createHash } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import type { AdvisoryFactRow } from "./advisoryFacts";
import type { AdvisoryCandidate } from "./advisoryFeeds";

const CHUNK = 200;
const COLUMNS =
  "cve_id, feed, vendor, title, advisory_url, advisory_title, product, signal, score, vector, exploited, publicly_disclosed, exploitability, cwes, affected, affected_total, fixes, disclosed_at, revised_at, retrieved_at";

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
      vendor: c.vendor ?? null,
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

/** The same updates give the same text, whatever order they, their fields or their products come in. */
const fixText = (fixes: unknown): string =>
  JSON.stringify(((fixes ?? []) as object[]).map((f) => JSON.stringify(Object.entries(f).map(([k, v]) => [k, Array.isArray(v) ? [...v].sort() : v]).sort(([a], [b]) => String(a).localeCompare(String(b))))).sort());
const at = (iso: string | null): number => (iso ? Date.parse(iso) : 0);

/** Notes where a source changed its fix advice for a CVE in a published threat (migration 123). An error message, or null. */
async function recordFixChanges(supabase: SupabaseClient, rows: AdvisoryFactRow[], now: Date): Promise<string | null> {
  const ids = [...new Set(rows.map((r) => r.cve_id))];
  const [before, tracked] = await Promise.all([
    supabase.from("threat_advisory_facts").select("cve_id, feed, fixes, revised_at").in("cve_id", ids),
    supabase.from("threat_cves").select("threat_id, cve_id, threats!inner(status)").eq("threats.status", "published").in("cve_id", ids),
  ]);
  const failed = before.error ?? tracked.error;
  if (failed) return isMissingSchemaError(failed) ? null : `could not compare the fix advice: ${failed.message}`;
  type Before = Pick<AdvisoryFactRow, "cve_id" | "feed" | "fixes" | "revised_at">;
  const old = new Map(((before.data ?? []) as Before[]).map((r) => [`${r.cve_id}|${r.feed}`, r]));
  const changes = rows.flatMap((r) => {
    const was = old.get(`${r.cve_id}|${r.feed}`);
    // An older advisory that names the same CVE is a different page, not new advice.
    if (!was || r.fixes.length === 0 || at(r.revised_at) < at(was.revised_at) || fixText(was.fixes) === fixText(r.fixes)) return [];
    const change_key = `${r.feed}:${createHash("sha256").update(fixText(r.fixes)).digest("hex")}`;
    return ((tracked.data ?? []) as unknown as Array<{ threat_id: string; cve_id: string }>)
      .filter((t) => t.cve_id === r.cve_id)
      .map((t) => ({ threat_id: t.threat_id, cve_id: r.cve_id, kind: "fix_advice", source: r.feed, change_key, created_at: now.toISOString() }));
  });
  if (changes.length === 0) return null;
  const { error } = await supabase.from("threat_changes").upsert(changes, { onConflict: "threat_id,cve_id,kind,change_key", ignoreDuplicates: true });
  return error && !isMissingSchemaError(error) ? `could not record changed fix advice: ${error.message}` : null;
}

export type StoreFactsResult = { stored: number; migrationPending: boolean; error: string | null };

/** Adds or refreshes the facts. Before migration 102 it does nothing and says so. */
export async function storeAdvisoryFacts(supabase: SupabaseClient, candidates: AdvisoryCandidate[], now: Date): Promise<StoreFactsResult> {
  const rows = factRows(candidates, now);
  let stored = 0;
  for (let i = 0; i < rows.length; i += CHUNK) {
    const chunk = rows.slice(i, i + CHUNK);
    // Before the new text replaces the old, which is the only copy of what it said.
    const changed = await recordFixChanges(supabase, chunk, now);
    if (changed) return { stored, migrationPending: false, error: changed };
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
