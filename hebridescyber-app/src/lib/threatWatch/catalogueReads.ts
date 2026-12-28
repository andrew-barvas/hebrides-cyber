// Reads of the whole published catalogue, for the engine and priorities. Every
// publish adds a version, so one plain read of the versions passes Supabase's
// 1,000-row cap long before the threats do, and a threat whose current version
// was cut off would be left out of the run without a word (pagedRead.ts).
import type { SupabaseClient } from "@supabase/supabase-js";
import { chunk, readAllRows, type ReadAll } from "../pagedRead";

export type PublishedRow = { id: string; slug: string; current_version: number };

/** Every published threat. Throws when it can't be read. */
export async function readPublishedThreats(supabase: SupabaseClient): Promise<PublishedRow[]> {
  const read = await readAllRows<PublishedRow>(() => supabase.from("threats").select("id, slug, current_version").eq("status", "published"));
  if (!read.ok) throw new Error(`Could not load published threats: ${read.error.message}`);
  return read.rows;
}

/** Every row of a per-threat table for these threats. `columns` must include id. */
export async function readForThreats<T extends { id: string }>(supabase: SupabaseClient, table: "threat_versions" | "threat_cves", columns: string, threatIds: string[]): Promise<ReadAll<T>> {
  const rows: T[] = [];
  for (const ids of chunk(threatIds)) {
    const read = await readAllRows<T>(() => supabase.from(table).select(columns).in("threat_id", ids));
    if (!read.ok) return read;
    for (const row of read.rows) rows.push(row);
  }
  return { ok: true, rows };
}
