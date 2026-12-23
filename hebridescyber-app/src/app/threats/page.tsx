// The public list of Threat Watch advisories
// (docs/superpowers/specs/2026-12-19-public-threat-advisories-design.md).
// First CISA's list, automatic (docs/superpowers/specs/2026-12-23-exploited-now-design.md),
// then our published advisories newest first, then retired ones under "No longer tracked".
import type { Metadata } from "next";
import Link from "next/link";
import { notFound } from "next/navigation";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { listPublicAdvisories, publicAdvisoriesEnabled, type PublicAdvisory } from "@/lib/threatWatch/publicAdvisories";
import { advisoryDate, firstSentence } from "@/lib/threatWatch/advisoryText";
import { exploitedListEnabled, listExploited, reviewedByCve } from "@/lib/threatWatch/exploitedPublic";
import { SeverityBadge } from "@/components/threatWatch/badges";
import ExploitedList from "@/components/threatWatch/ExploitedList";

// Rendered on every request: Azure Static Web Apps never refreshes a revalidated page (see feed.xml/route.ts).
export const dynamic = "force-dynamic";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

export const metadata: Metadata = {
  title: "Threat advisories | Hebrides Cyber",
  description: "The vulnerabilities attackers are using now, updated through the day, and our plain-English advisories on the ones that matter to UK businesses.",
  alternates: { canonical: `${SITE_URL}/threats` },
};

function Row({ a }: { a: PublicAdvisory }) {
  const kev = a.cves.some((c) => c.kevDateAdded);
  return (
    <li className="border-b border-slate-200 py-4 dark:border-cyberborder">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <SeverityBadge severity={a.severity} />
        {kev && <span className="rounded-full border border-danger/40 px-2 py-0.5 text-xs text-danger">Known exploited</span>}
        <span className="font-mono text-xs text-slatedark/60 dark:text-cybermuted">{advisoryDate(a.versionPublishedAt)}</span>
      </div>
      <Link href={`/threats/${a.slug}`} className="mt-1 block text-lg font-semibold text-slatedark hover:text-atlantic dark:text-cybertext dark:hover:text-neon">
        {a.name}
      </Link>
      <p className="mt-1 text-slatedark/80 dark:text-cybermuted">{firstSentence(a.summary)}</p>
    </li>
  );
}

export default async function ThreatAdvisoriesPage() {
  if (!(await publicAdvisoriesEnabled(supabaseAdmin))) notFound();
  const [result, exploited] = await Promise.all([
    listPublicAdvisories(supabaseAdmin),
    exploitedListEnabled(supabaseAdmin).then((on) => (on ? listExploited(supabaseAdmin) : null)),
  ]);
  if (!result.ok) throw new Error(`Couldn't load the advisories: ${result.error}`);
  const published = result.value.filter((a) => a.status === "published");
  const retired = result.value.filter((a) => a.status === "retired");
  // Nothing to show until the first sync has run (or before migration 110).
  const list = exploited?.ok && (exploited.value.lastCheckedAt || exploited.value.entries.length > 0) ? exploited.value : null;

  return (
    <div className="bg-slatelight dark:bg-cyberbg min-h-screen">
      <div className="mx-auto max-w-3xl px-6 pt-14 pb-16">
        <h1 className="text-3xl font-bold text-slatedark dark:text-cybertext sm:text-4xl">Threat advisories</h1>
        <p className="mt-3 text-slatedark/80 dark:text-cybermuted">
          The vulnerabilities attackers are using now, and our plain-English advisories on the ones that matter to UK businesses.
        </p>
        <p className="mt-2 text-sm">
          <a href="/feed.xml" className="text-atlantic underline-offset-2 hover:underline dark:text-neon">
            Follow new advisories by RSS
          </a>
        </p>

        {list && (
          <nav aria-label="On this page" className="mt-6 flex flex-wrap gap-x-6 gap-y-2 text-sm">
            <a href="#exploited-now" className="py-1 text-atlantic underline-offset-2 hover:underline dark:text-neon">
              Being exploited now ({list.entries.length})
            </a>
            <a href="#our-advisories" className="py-1 text-atlantic underline-offset-2 hover:underline dark:text-neon">
              Our advisories ({published.length})
            </a>
          </nav>
        )}
        {list && <ExploitedList list={list} reviewed={reviewedByCve(result.value)} now={new Date()} />}
        {exploited && !exploited.ok && (
          <p role="note" className="mt-8 rounded-md border border-warning/40 bg-warning/10 p-3 text-sm text-warning">
            We couldn&apos;t load the list of vulnerabilities being exploited now. Please try again in a few minutes.
          </p>
        )}

        <h2 id="our-advisories" className="mt-12 scroll-mt-24 text-2xl font-semibold text-slatedark dark:text-cybertext">
          Our advisories
        </h2>
        <p className="mt-2 text-slatedark/80 dark:text-cybermuted">Written and reviewed by us, with what to do about each.</p>
        <ul className="mt-4">
          {published.map((a) => (
            <Row key={a.slug} a={a} />
          ))}
        </ul>
        {published.length === 0 && <p className="mt-4 text-slatedark/70 dark:text-cybermuted">No advisories yet.</p>}

        {retired.length > 0 && (
          <>
            <h2 className="mt-12 text-xl font-semibold text-slatedark dark:text-cybertext">No longer tracked</h2>
            <ul className="mt-2">
              {retired.map((a) => (
                <Row key={a.slug} a={a} />
              ))}
            </ul>
          </>
        )}
      </div>
    </div>
  );
}
