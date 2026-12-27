// Our own advisories in CSAF 2.0, OASIS's format for security advisories that
// other tools read: https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html
//
// Profile "csaf_base". The richer ones need a product tree, and our advisories
// say what is affected in words. Only what a published version says goes in:
// how likely an attack is changes daily, and CSAF wants a new version for any
// change, so the document points to the page for that.
import type { SupabaseClient } from "@supabase/supabase-js";
import { advisoryUrl } from "./advisoryText";
import type { PublicAdvisory } from "./publicAdvisories";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
const ID_PREFIX = "hc-";

export type AdvisoryVersion = { version: number; publishedAt: string };

/** CSAF names the file after the tracking id. */
export const csafFile = (slug: string) => `${ID_PREFIX}${slug}.json`;
/** The slug in a file name, or null when it isn't one of ours. */
export const slugFromCsafFile = (file: string) => /^hc-([a-z0-9][a-z0-9-]{1,79})\.json$/.exec(file)?.[1] ?? null;

export async function advisoryVersions(supabase: SupabaseClient, slug: string): Promise<AdvisoryVersion[]> {
  const threat = await supabase.from("threats").select("id").eq("slug", slug).maybeSingle();
  if (threat.error || !threat.data) throw new Error(threat.error?.message ?? "no such advisory");
  const { data, error } = await supabase.from("threat_versions").select("version, published_at").eq("threat_id", (threat.data as { id: string }).id).order("version", { ascending: true });
  if (error) throw new Error(error.message);
  return ((data ?? []) as Array<{ version: number; published_at: string }>).map((v) => ({ version: v.version, publishedAt: v.published_at }));
}

const iso = (at: string) => new Date(at).toISOString();
const filled = (text: string | null) => (text?.trim() ? text.trim() : null);

/** `versions` in order, first to current. */
export function csafDocument(a: PublicAdvisory, versions: AdvisoryVersion[]) {
  const history = versions.filter((v) => v.version <= a.version);
  if (history.length !== a.version || history.some((v, i) => v.version !== i + 1)) throw new Error("the advisory's versions are incomplete");
  const page = advisoryUrl(a.slug);
  const affected = filled(a.affectedText);
  const fix = [filled(a.fixText), ...a.guidance.fix.map((g) => filled(g.text))].filter((t): t is string => t !== null);
  const after = a.guidance.afterPatch.map((g) => filled(g.text)).filter((t): t is string => t !== null);
  const mitigation = filled(a.mitigationText);
  const remediations = [...fix.map((details) => ({ category: "vendor_fix", details, url: page })), ...(mitigation ? [{ category: "mitigation", details: mitigation, url: page }] : [])];
  return {
    document: {
      category: "csaf_base",
      csaf_version: "2.0",
      title: a.name,
      lang: "en",
      aggregate_severity: { text: a.severity },
      distribution: { tlp: { label: "WHITE", url: "https://www.first.org/tlp/v1/" } },
      publisher: { category: "other", name: "Hebrides Cyber", namespace: SITE_URL },
      notes: [
        { category: "summary", title: "Summary", text: a.summary },
        ...(affected ? [{ category: "general", title: "What is affected", text: affected }] : []),
        ...(after.length > 0 ? [{ category: "general", title: "After you update", text: after.join("\n") }] : []),
        { category: "general", title: "Exploitation", text: `Whether attackers are using this, and how likely it is, can change between versions. The current position is at ${page}` },
      ],
      references: [
        { category: "self", summary: "This document", url: `${SITE_URL}/threats/csaf/${csafFile(a.slug)}` },
        { category: "self", summary: "The advisory as a web page", url: page },
        ...a.sources.map((s) => ({ category: "external", summary: s.title, url: s.url })),
      ],
      tracking: {
        id: `${ID_PREFIX}${a.slug}`,
        status: "final",
        version: String(a.version),
        initial_release_date: iso(history[0].publishedAt),
        current_release_date: iso(history[history.length - 1].publishedAt),
        revision_history: history.map((v) => ({ number: String(v.version), date: iso(v.publishedAt), summary: v.version === 1 ? "First published." : "Updated." })),
      },
    },
    ...(a.cves.length > 0 && {
      vulnerabilities: a.cves.map((c) => ({
        cve: c.cveId,
        references: [{ category: "external", summary: `${c.cveId} in the National Vulnerability Database`, url: `https://nvd.nist.gov/vuln/detail/${c.cveId}` }],
        ...(remediations.length > 0 && { remediations }),
      })),
    }),
  };
}
