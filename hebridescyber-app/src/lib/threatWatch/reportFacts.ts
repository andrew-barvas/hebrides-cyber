// What a Threat Watch report says about each threat beyond its name: its CVEs and
// the sources behind it, from the published version. And how the answers were
// worked out, with what they can't tell you, which every report prints.
import type { SupabaseClient } from "@supabase/supabase-js";
import { chunk } from "../pagedRead";
import { readSnapshot } from "./catalogue";

export type ThreatFacts = { cves: string[]; sources: Array<{ title: string; url: string; retrievedAt: string | null }> };

/** By slug. Null when it couldn't be read: the report says so, never "no CVEs". */
export async function loadThreatFacts(supabase: SupabaseClient, slugs: readonly string[]): Promise<Record<string, ThreatFacts> | null> {
  const out: Record<string, ThreatFacts> = {};
  for (const part of chunk([...new Set(slugs)])) {
    const threats = await supabase.from("threats").select("id, slug, current_version").in("slug", part);
    if (threats.error) return null;
    const rows = (threats.data ?? []) as Array<{ id: string; slug: string; current_version: number }>;
    if (rows.length === 0) continue;
    // One row each: the version in use, not every version there has been.
    const versions = await supabase.from("threat_versions").select("threat_id, version, snapshot").in("threat_id", rows.map((r) => r.id)).in("version", [...new Set(rows.map((r) => r.current_version))]);
    if (versions.error) return null;
    const snapshots = new Map(((versions.data ?? []) as Array<{ threat_id: string; version: number; snapshot: unknown }>).map((v) => [`${v.threat_id}:${v.version}`, v.snapshot]));
    for (const r of rows) {
      const s = readSnapshot(snapshots.get(`${r.id}:${r.current_version}`));
      if (s) out[r.slug] = { cves: s.cves, sources: s.sources.map(({ title, url, retrievedAt }) => ({ title, url, retrievedAt })) };
    }
  }
  return out;
}

export const METHOD_TITLE = "How we worked this out, and its limits";
export const METHOD: readonly string[] = [
  "We compare the software and versions we can read with the versions each threat affects. They come from your website scans, the device agent and the kit you list. We don't attack anything to get an answer.",
  "Exposed means we saw an affected version. It isn't proof that the flaw can be used against you, and it doesn't mean anyone has.",
  "Possibly exposed means we can see the software but not enough to tell whether it has the fix.",
  "Not seen means we didn't see it with what we can reach. It isn't proof that it's absent.",
  "Couldn't check means a check failed or its information was too old. It is never counted as clear.",
  "Confidence is how far the evidence supports the answer. It isn't how likely an attack is.",
  "Only threats published in Threat Watch are covered. That isn't every known flaw.",
];
/** For a one-page report, where the whole list won't fit. */
export const METHOD_SHORT = "From the versions we could read, for the threats published in Threat Watch. Exposed isn't proof a flaw can be used against you, and not seen isn't proof it's absent.";
