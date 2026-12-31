// A public Threat Watch advisory (docs/superpowers/specs/2026-12-19-public-threat-advisories-design.md).
// Drawn from the threat's published snapshot through publicAdvisories.ts,
// which keeps detection logic and customer data on the server. Curator text
// renders as plain text, never as HTML or markdown. No exploit links: CVEs
// link to NVD, and public-exploit status is yes/no only.
//
// A CVE address (/threats/cve-2026-12345) with no advisory of ours shows the
// automatic entry instead (docs/superpowers/specs/2026-12-23-exploited-now-design.md).
import type { Metadata } from "next";
import Link from "next/link";
import { headers } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { listPublicAdvisories, loadPublicAdvisory, publicAdvisoriesEnabled, type PublicAdvisory } from "@/lib/threatWatch/publicAdvisories";
import { movedText } from "@/lib/threatWatch/likelihoodText";
import { advisoryDate, advisoryUrl, epssWording, firstSentence } from "@/lib/threatWatch/advisoryText";
import { autoListEnabled, isCveSlug, loadVuln, reviewedByCve, vulnSlug, type PublicVuln } from "@/lib/threatWatch/publicVulns";
import { summaryOf } from "@/lib/threatWatch/vulnText";
import { SeverityBadge } from "@/components/threatWatch/badges";
import { csafFile } from "@/lib/threatWatch/csaf";
import AdvisoryCta from "@/components/threatWatch/AdvisoryCta";
import VulnPage from "@/components/threatWatch/VulnPage";

// Rendered on every request: Azure Static Web Apps never refreshes a revalidated page (see feed.xml/route.ts).
export const dynamic = "force-dynamic";

type Props = { params: Promise<{ slug: string }> };

type Shown = { advisory: PublicAdvisory; vuln: null } | { advisory: null; vuln: PublicVuln };

/** The advisory, or the automatic entry for a CVE address. notFound() when the pages are off or there is neither. A failed read throws. */
async function shownAt(slug: string): Promise<Shown> {
  if (!(await publicAdvisoriesEnabled(supabaseAdmin))) notFound();
  const result = await loadPublicAdvisory(supabaseAdmin, slug);
  if (!result.ok) throw new Error(`Couldn't load the advisory: ${result.error}`);
  if (result.value) return { advisory: result.value, vuln: null };
  if (!isCveSlug(slug) || !(await autoListEnabled(supabaseAdmin))) notFound();
  const found = await loadVuln(supabaseAdmin, slug);
  if (!found.ok) throw new Error(`Couldn't load the vulnerability: ${found.error}`);
  if (!found.value) notFound();
  // Our own advisory says more, so it takes over the address. If the list can't be read, the automatic entry still stands.
  const ours = await listPublicAdvisories(supabaseAdmin);
  const reviewed = ours.ok ? reviewedByCve(ours.value).get(found.value.cveId) : undefined;
  if (reviewed) redirect(`/threats/${reviewed}`);
  return { advisory: null, vuln: found.value };
}

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { slug } = await params;
  const { advisory, vuln } = await shownAt(slug);
  if (vuln) {
    const title = `${vuln.product}: ${vuln.cveId}${vuln.exploited ? " is being exploited" : ""}`;
    const description = `${firstSentence(summaryOf(vuln)[0])} What it is, who's affected and how to fix it.`;
    const url = advisoryUrl(vulnSlug(vuln.cveId));
    return {
      title: `${title} | Hebrides Cyber`,
      description,
      alternates: { canonical: url },
      openGraph: { title, description, url, type: "article", images: [{ url: "/brand/social/share-1200x630.png" }] },
    };
  }
  const description = firstSentence(advisory.summary);
  const url = advisoryUrl(advisory.slug);
  return {
    title: `${advisory.name}: what it is and how to fix it | Hebrides Cyber`,
    description,
    alternates: { canonical: url },
    openGraph: { title: advisory.name, description, url, type: "article", images: [{ url: "/brand/social/share-1200x630.png" }] },
  };
}

const LINK = "text-atlantic underline-offset-2 hover:underline dark:text-neon";
const EXTERNAL = "noopener noreferrer nofollow";

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="mt-8">
      <h2 className="text-xl font-semibold text-slatedark dark:text-cybertext">{title}</h2>
      <div className="mt-2 space-y-2 text-slatedark/80 dark:text-cybermuted">{children}</div>
    </section>
  );
}

function Steps({ steps }: { steps: PublicAdvisory["guidance"]["fix"] }) {
  return (
    <ul className="list-disc space-y-1 pl-5">
      {steps.map((s, i) => (
        <li key={i}>
          {s.text}
          {s.linkUrl && (
            <>
              {" "}
              <a href={s.linkUrl} rel={EXTERNAL} target="_blank" className={LINK}>
                (vendor guidance)
              </a>
            </>
          )}
        </li>
      ))}
    </ul>
  );
}

export default async function ThreatAdvisoryPage({ params }: Props) {
  const { slug } = await params;
  const { advisory: a, vuln } = await shownAt(slug);
  if (vuln) return <VulnPage vuln={vuln} />;
  const nonce = (await headers()).get("x-nonce") ?? undefined;

  const kev = a.cves.map((c) => c.kevDateAdded).filter((d): d is string => Boolean(d)).sort()[0] ?? null;
  const ransomware = a.cves.some((c) => c.kevRansomware);
  const updated = Date.parse(a.versionPublishedAt) > Date.parse(a.publishedAt);
  const likelihood = a.cves
    .map((c) => ({ c, words: epssWording(c.epss, c.epssPercentile), moved: movedText(c.epss, c.epssMoved) }))
    .filter((x) => x.words !== null || x.c.publicExploit !== "unknown");
  const jsonLd = {
    "@context": "https://schema.org",
    "@type": "Article",
    headline: a.name,
    description: firstSentence(a.summary),
    datePublished: a.publishedAt,
    dateModified: a.versionPublishedAt,
    mainEntityOfPage: advisoryUrl(a.slug),
    publisher: { "@type": "Organization", name: "Hebrides Cyber" },
  };

  return (
    <div className="bg-slatelight dark:bg-cyberbg min-h-screen">
      <script type="application/ld+json" nonce={nonce} dangerouslySetInnerHTML={{ __html: JSON.stringify(jsonLd).replace(/</g, "\\u003c") }} />
      <article className="mx-auto max-w-3xl px-6 pt-14 pb-16">
        <Link href="/threats" className="mb-6 inline-flex font-mono text-xs text-slatedark/80 hover:text-atlantic dark:text-cybertext/60 dark:hover:text-neon">
          ← all threat advisories
        </Link>

        {a.status === "retired" && a.retiredAt && (
          <p role="note" className="mb-6 rounded-md border border-warning/40 bg-warning/10 p-3 text-sm text-warning">
            No longer tracked since {advisoryDate(a.retiredAt)}. This advice may be out of date.
          </p>
        )}

        <div className="flex flex-wrap items-center gap-2 text-sm">
          <SeverityBadge severity={a.severity} />
          {kev && <span className="rounded-full border border-danger/40 px-2 py-0.5 text-danger">Known exploited (CISA, {advisoryDate(kev)})</span>}
          {ransomware && <span className="rounded-full border border-danger/40 px-2 py-0.5 text-danger">Used in ransomware</span>}
        </div>
        <h1 className="mt-3 text-3xl font-bold leading-tight text-slatedark dark:text-cybertext sm:text-4xl">{a.name}</h1>
        <p className="mt-3 flex flex-wrap gap-x-3 gap-y-1 font-mono text-xs text-slatedark/80 dark:text-cybermuted">
          {a.cves.map((c) => (
            <a key={c.cveId} href={`https://nvd.nist.gov/vuln/detail/${c.cveId}`} rel={EXTERNAL} target="_blank" className={LINK}>
              {c.cveId}
            </a>
          ))}
          {a.disclosedAt && <span>Disclosed {advisoryDate(a.disclosedAt)}</span>}
          <span>First published {advisoryDate(a.publishedAt)}</span>
          {updated && <span>Updated {advisoryDate(a.versionPublishedAt)}</span>}
        </p>

        <Section title="What's happening">
          <p className="whitespace-pre-line">{a.summary}</p>
        </Section>
        <Section title="Who's affected">
          <p className="whitespace-pre-line">{a.affectedText}</p>
        </Section>
        <Section title="How to fix it">
          {a.fixText && <p className="whitespace-pre-line">{a.fixText}</p>}
          {a.guidance.fix.length > 0 && <Steps steps={a.guidance.fix} />}
        </Section>
        {a.mitigationText && (
          <Section title="If you can't patch yet">
            <p className="whitespace-pre-line">{a.mitigationText}</p>
          </Section>
        )}
        {a.guidance.afterPatch.length > 0 && (
          <Section title="After patching">
            <Steps steps={a.guidance.afterPatch} />
          </Section>
        )}
        {likelihood.length > 0 && (
          <Section title="Likelihood">
            <ul className="space-y-1">
              {likelihood.map(({ c, words, moved }) => (
                <li key={c.cveId}>
                  {a.cves.length > 1 && <span className="font-mono text-xs">{c.cveId}: </span>}
                  {words}
                  {words && c.publicExploit !== "unknown" && ". "}
                  {c.publicExploit !== "unknown" && `Public exploit code seen: ${c.publicExploit}`}
                  {moved && `${words || c.publicExploit !== "unknown" ? ". " : ""}The chance of attack in the next 30 days: ${moved.charAt(0).toLowerCase()}${moved.slice(1)}`}
                </li>
              ))}
            </ul>
          </Section>
        )}
        {a.changeLog && a.changeLog.length > 0 && (
          <Section title="What's changed">
            <ol className="space-y-3">
              {a.changeLog.map((e) => (
                <li key={e.date} className="sm:flex sm:gap-4">
                  <time dateTime={e.date} className="block shrink-0 font-mono text-xs leading-6 text-slatedark/80 dark:text-cybermuted sm:w-28">
                    {advisoryDate(e.date)}
                  </time>
                  <ul className="min-w-0 space-y-1">
                    {e.changes.map((c) => (
                      <li key={c}>{c}</li>
                    ))}
                  </ul>
                </li>
              ))}
            </ol>
          </Section>
        )}
        {a.sources.length > 0 && (
          <Section title="Sources">
            <ul className="list-disc space-y-1 pl-5">
              {a.sources.map((s) => (
                <li key={s.url}>
                  <a href={s.url} rel={EXTERNAL} target="_blank" className={LINK}>
                    {s.title}
                  </a>
                </li>
              ))}
            </ul>
          </Section>
        )}
        <p className="mt-6 text-sm">
          <a href={`/threats/csaf/${csafFile(a.slug)}`} className={LINK}>
            This advisory in CSAF, for security tools
          </a>
        </p>

        <AdvisoryCta slug={a.slug} checks={a.checks} retired={a.status === "retired"} />
      </article>
    </div>
  );
}
