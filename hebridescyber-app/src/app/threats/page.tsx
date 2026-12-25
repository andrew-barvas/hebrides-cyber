// The public threats page. First the automatic list: what CISA, Microsoft,
// Oracle and the NCSC have published
// (docs/superpowers/specs/2026-12-23-exploited-now-design.md). Then our own
// advisories (2026-12-19-public-threat-advisories-design.md), newest first, and
// retired ones under "No longer tracked". One search and set of filters covers
// all of it.
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { listPublicAdvisories, publicAdvisoriesEnabled, type PublicAdvisory } from "@/lib/threatWatch/publicAdvisories";
import { advisoryDateTime, firstSentence } from "@/lib/threatWatch/advisoryText";
import { autoListEnabled, listIsLate, listVulns, reviewedByCve, vulnItem } from "@/lib/threatWatch/publicVulns";
import { filterFromParams } from "@/lib/threatWatch/vulnFilter";
import { kindOf } from "@/lib/threatWatch/vulnKinds";
import ThreatBrowser, { type AdvisoryItem } from "@/components/threatWatch/ThreatBrowser";
import { KEV_CATALOG_URL } from "@/components/threatWatch/VulnPage";

// Rendered on every request: Azure Static Web Apps never refreshes a revalidated page (see feed.xml/route.ts).
export const dynamic = "force-dynamic";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

export const metadata: Metadata = {
  title: "Threat advisories | Hebrides Cyber",
  description: "Serious software vulnerabilities and the ones attackers are using now, updated through the day, with what to do about each.",
  alternates: { canonical: `${SITE_URL}/threats`, types: { "application/rss+xml": `${SITE_URL}/threats/feed.xml` } },
};

const LINK = "text-atlantic underline-offset-2 hover:underline dark:text-neon";

function advisoryItem(a: PublicAdvisory): AdvisoryItem {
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

type Props = { searchParams?: Promise<Record<string, string | string[] | undefined>> };

export default async function ThreatAdvisoriesPage({ searchParams }: Props) {
  if (!(await publicAdvisoriesEnabled(supabaseAdmin))) notFound();
  const [result, auto, params] = await Promise.all([
    listPublicAdvisories(supabaseAdmin),
    autoListEnabled(supabaseAdmin).then((on) => (on ? listVulns(supabaseAdmin) : null)),
    searchParams ?? {},
  ]);
  if (!result.ok) throw new Error(`Couldn't load the advisories: ${result.error}`);
  // Nothing to show until the first sync has run (or before migration 110).
  const list = auto?.ok && (auto.value.lastCheckedAt || auto.value.vulns.length > 0) ? auto.value : null;
  const reviewed = reviewedByCve(result.value);
  const now = new Date();
  const initial = filterFromParams((k) => {
    const v = (params as Record<string, string | string[] | undefined>)[k];
    return Array.isArray(v) ? v[0] : v;
  });

  return (
    <div className="bg-slatelight dark:bg-cyberbg min-h-screen">
      <div className="mx-auto max-w-3xl px-6 pt-14 pb-16">
        <h1 className="text-3xl font-bold text-slatedark dark:text-cybertext sm:text-4xl">Threat advisories</h1>
        <p className="mt-3 text-slatedark/80 dark:text-cybermuted">Serious software vulnerabilities, including the ones attackers are using now, with what to do about each.</p>
        <p className="mt-2 text-sm">
          <a href="/threats/feed.xml" className={LINK}>
            Follow new threats by RSS
          </a>
          {" · "}
          <Link href="/threat-watch" className="text-atlantic underline-offset-2 hover:underline dark:text-neon">
            See how Threat Watch checks your own sites
          </Link>
        </p>
        {auto && !auto.ok && (
          <p role="note" className="mt-6 rounded-md border border-warning/40 bg-warning/10 p-3 text-sm text-warning">
            We couldn&apos;t load the latest vulnerabilities. Please try again in a few minutes.
          </p>
        )}

        <ThreatBrowser items={list && list.vulns.map((v) => vulnItem(v, reviewed))} advisories={result.value.map(advisoryItem)} initial={initial} today={now.toISOString().slice(0, 10)}>
          {list && (
            <>
              <p className="mt-2 text-slatedark/80 dark:text-cybermuted">
                Added automatically from{" "}
                <a href={KEV_CATALOG_URL} rel="noopener noreferrer nofollow" target="_blank" className={LINK}>
                  CISA&apos;s list of exploited vulnerabilities
                </a>
                , and the most serious from Microsoft, Oracle and the NCSC. If you use something marked &quot;Being exploited&quot;, update it first.
              </p>
              {list.lastCheckedAt && <p className="mt-2 text-sm text-slatedark/70 dark:text-cybermuted">Last checked {advisoryDateTime(list.lastCheckedAt)}.</p>}
              {listIsLate(list, now) && (
                <p role="note" className="mt-3 rounded-md border border-warning/40 bg-warning/10 p-3 text-sm text-warning">
                  Our latest check didn&apos;t finish, so the newest entries may be missing.
                </p>
              )}
            </>
          )}
        </ThreatBrowser>
      </div>
    </div>
  );
}
