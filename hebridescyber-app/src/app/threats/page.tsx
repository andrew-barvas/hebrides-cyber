// The public threats page. First the automatic list: what CISA, Microsoft,
// Oracle, NVD and the NCSC have published
// (docs/superpowers/specs/2026-12-23-exploited-now-design.md). Then our own
// advisories (2026-12-19-public-threat-advisories-design.md), newest first, and
// retired ones under "No longer tracked". One search and set of filters covers
// all of it.
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { listPublicAdvisories, publicAdvisoriesEnabled } from "@/lib/threatWatch/publicAdvisories";
import { advisoryDateTime } from "@/lib/threatWatch/advisoryText";
import { advisoryItem } from "@/lib/threatWatch/publicItems";
import { autoListEnabled, listIsLate, listVulns, reviewedByCve, vulnItem } from "@/lib/threatWatch/publicVulns";
import { NVD_NOTICE } from "@/lib/threatWatch/nvdNotice";
import { filterFromParams } from "@/lib/threatWatch/vulnFilter";
import RefreshWhenStale from "@/components/RefreshWhenStale";
import ThreatBrowser from "@/components/threatWatch/ThreatBrowser";
import { KEV_CATALOG_URL } from "@/components/threatWatch/VulnPage";

// Rendered on every request: Azure Static Web Apps never refreshes a revalidated page (see feed.xml/route.ts).
export const dynamic = "force-dynamic";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

export const metadata: Metadata = {
  title: "Threat advisories | Hebrides Cyber",
  description: "Serious software vulnerabilities and the ones attackers are using now, updated through the day, with what to do about each.",
  alternates: { canonical: `${SITE_URL}/threats`, types: { "application/rss+xml": `${SITE_URL}/threats/feed.xml`, "application/json": `${SITE_URL}/threats/list.json` } },
};

const LINK = "text-atlantic underline-offset-2 hover:underline dark:text-neon";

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
      <RefreshWhenStale minutes={30} />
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
        <details className="mt-3 text-sm text-slatedark/80 dark:text-cybermuted">
          <summary className={`${LINK} w-fit cursor-pointer`}>Follow in Slack or Teams</summary>
          <dl className="mt-2 space-y-3">
            <div>
              <dt className="font-medium text-slatedark dark:text-cybertext">Slack</dt>
              <dd>
                Add Slack&apos;s own RSS app to your workspace, then send this in the channel you want it in:
                <code className="mt-1 block break-all font-mono">{`/feed subscribe ${SITE_URL}/threats/feed.xml`}</code>
              </dd>
            </div>
            <div>
              <dt className="font-medium text-slatedark dark:text-cybertext">Microsoft Teams</dt>
              <dd>
                In Power Automate, start from Microsoft&apos;s template that posts to Teams when an RSS item is published. Choose your channel, and give it this feed:
                <code className="mt-1 block break-all font-mono">{`${SITE_URL}/threats/feed.xml`}</code>
              </dd>
            </div>
          </dl>
        </details>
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
                , and the most serious from Microsoft, Oracle, the NCSC and other widely used makers such as Cisco, Fortinet and Apple. If you use something marked &quot;Being exploited&quot;, update it first.
              </p>
              {list.lastCheckedAt && <p className="mt-2 text-sm text-slatedark/80 dark:text-cybermuted">Last checked {advisoryDateTime(list.lastCheckedAt)}.</p>}
              <p className="mt-2 text-xs text-slatedark/80 dark:text-cybermuted">{NVD_NOTICE}</p>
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
