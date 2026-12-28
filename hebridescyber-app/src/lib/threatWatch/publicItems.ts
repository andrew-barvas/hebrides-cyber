// Everything the public threat list holds, in the shape its filters read: used
// by /threats and by saved searches (threatSearches.ts), so both match the same.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { AdvisoryItem } from "@/components/threatWatch/ThreatBrowser";
import { firstSentence } from "./advisoryText";
import { listPublicAdvisories, type AdvisoriesResult, type PublicAdvisory } from "./publicAdvisories";
import { autoListEnabled, listVulns, reviewedByCve, vulnItem } from "./publicVulns";
import type { ListItem } from "./vulnFilter";
import { kindOf } from "./vulnKinds";

export function advisoryItem(a: PublicAdvisory): AdvisoryItem {
  return {
    key: a.slug,
    href: `/threats/${a.slug}`,
    cves: a.cves.map((c) => c.cveId),
    product: a.name,
    vendor: null,
    name: a.name,
    kind: kindOf(`${a.name} ${a.summary}`).id,
    date: a.versionPublishedAt.slice(0, 10),
    exploited: a.cves.some((c) => c.kevDateAdded),
    ransomware: a.cves.some((c) => c.kevRansomware),
    critical: a.severity === "critical",
    score: null,
    cwes: [],
    epss: null,
    sources: ["ours"],
    severity: a.severity,
    summary: firstSentence(a.summary),
    retired: a.status === "retired",
  };
}

/** The whole current list, without advisories we no longer track. Null while the list is switched off. */
export async function loadPublicItems(supabase: SupabaseClient): Promise<AdvisoriesResult<ListItem[] | null>> {
  if (!(await autoListEnabled(supabase))) return { ok: true, value: null };
  const [advisories, vulns] = await Promise.all([listPublicAdvisories(supabase), listVulns(supabase)]);
  if (!advisories.ok) return advisories;
  if (!vulns.ok) return vulns;
  const reviewed = reviewedByCve(advisories.value);
  return { ok: true, value: [...vulns.value.vulns.map((v) => vulnItem(v, reviewed)), ...advisories.value.map(advisoryItem).filter((a) => !a.retired)] };
}
