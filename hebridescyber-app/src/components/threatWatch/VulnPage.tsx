// One automatic entry, at /threats/cve-...
// (docs/superpowers/specs/2026-12-23-exploited-now-design.md). The summary and
// fix are fixed sentences chosen by stored facts (vulnText.ts); CISA's
// description is quoted. All of it renders as plain text.
import Link from "next/link";
import { buttonVariants } from "@/components/ui/button";
import { FEED_LABELS } from "@/lib/threatWatch/advisoryFacts";
import { advisoryDate } from "@/lib/threatWatch/advisoryText";
import { movedText, percentText } from "@/lib/threatWatch/likelihoodText";
import { PLUGIN_VENDOR } from "@/lib/threatWatch/nvdNotice";
import type { PublicVuln } from "@/lib/threatWatch/publicVulns";
import { NVD_NOTICE } from "@/lib/threatWatch/nvdNotice";
import { SOURCE_LABELS } from "@/lib/threatWatch/vulnFilter";
import { weaknessLabel } from "@/lib/threatWatch/weaknesses";
import { affectedOf, fixOf, summaryOf } from "@/lib/threatWatch/vulnText";
import { cn } from "@/lib/utils";

export const KEV_CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog";
const LINK = "break-words text-atlantic underline-offset-2 hover:underline dark:text-neon";
const EXTERNAL = { rel: "noopener noreferrer nofollow", target: "_blank" } as const;
const PILL = "rounded-full border px-2 py-0.5";
const H2 = "text-xl font-semibold text-slatedark dark:text-cybertext";
const BODY = "mt-2 space-y-2 text-slatedark/80 dark:text-cybermuted";

export default function VulnPage({ vuln: v }: { vuln: PublicVuln }) {
  const cisa = v.sources.includes("cisa");
  const moved = movedText(v.epss, v.epssMoved);
  const fix = fixOf(v);
  const affected = affectedOf(v.vendorFacts);
  const from = v.sources.map((s) => SOURCE_LABELS[s]).join(" and ");
  return (
    <div className="bg-slatelight dark:bg-cyberbg min-h-screen">
      <article className="mx-auto max-w-3xl px-6 pt-14 pb-16">
        <Link href="/threats" className="mb-6 inline-flex font-mono text-xs text-slatedark/80 hover:text-atlantic dark:text-cybertext/60 dark:hover:text-neon">
          ← all threat advisories
        </Link>
        <div className="flex flex-wrap items-center gap-2 text-sm">
          {v.exploited && <span className={cn(PILL, "border-danger/40 text-danger")}>{cisa ? `Known exploited (CISA, ${advisoryDate(v.date)})` : "Being exploited"}</span>}
          {v.ransomware && <span className={cn(PILL, "border-danger/40 text-danger")}>Used in ransomware</span>}
          {v.score !== null && <span className={cn(PILL, "border-warning/40 text-warning")}>Severity {v.score.toFixed(1)}</span>}
          <span className={cn(PILL, "border-slate-300 text-slatedark/80 dark:border-cyberborder dark:text-cybermuted")}>Automatic, from {from}</span>
        </div>
        <h1 className="mt-3 break-words text-3xl font-bold leading-tight text-slatedark dark:text-cybertext sm:text-4xl">{v.name}</h1>
        <p className="mt-3 font-mono text-sm text-slatedark/80 dark:text-cybermuted">
          {v.cveId}
          {!cisa && `, published ${advisoryDate(v.date)}`}
        </p>

        <section className="mt-8">
          <h2 className={H2}>What&apos;s happening</h2>
          <div className={BODY}>
            <p>{summaryOf(v).join(" ")}</p>
            {v.description && (
              <>
                <p>CISA describes it like this:</p>
                <blockquote className="border-l-2 border-slate-300 pl-4 dark:border-cyberborder">{v.description}</blockquote>
              </>
            )}
            {v.cwes.length > 0 && <p>Type of weakness: {v.cwes.map(weaknessLabel).join(", ")}.</p>}
            {v.epss !== null && (
              <p>
                Chance that attackers anywhere use it in the next 30 days: {percentText(v.epss)} (FIRST&apos;s EPSS score).{moved && ` ${moved}`} It isn&apos;t your own chance of being attacked.
              </p>
            )}
          </div>
        </section>
        <section className="mt-8">
          <h2 className={H2}>Who&apos;s affected</h2>
          <div className={BODY}>
            {affected ? (
              <>
                <p>Anyone using one of these:</p>
                <ul className="list-disc space-y-1 pl-5">
                  {affected.names.map((n) => (
                    <li key={n}>{n}</li>
                  ))}
                </ul>
                {affected.more > 0 && <p>And {affected.more} more, listed in the vendor&apos;s advisory.</p>}
              </>
            ) : (
              <p>Anyone using {v.product}. The vendor&apos;s advisory says which versions.</p>
            )}
          </div>
        </section>
        <section className="mt-8">
          <h2 className={H2}>How to fix it</h2>
          <div className={BODY}>
            <p>{fix.intro}</p>
            {fix.updates.length > 0 && (
              <ul className="list-disc space-y-1 pl-5">
                {fix.updates.map((u) => (
                  <li key={u}>{u}</li>
                ))}
              </ul>
            )}
            {fix.after.length > 0 && <p>{fix.after.join(" ")}</p>}
            <p>If someone else looks after your IT, send them this page.</p>
          </div>
        </section>
        <section className="mt-8">
          <h2 className={H2}>Sources</h2>
          <ul className={cn(BODY, "list-disc space-y-1 pl-5")}>
            {/* NVD's own page is linked below. */}
            {v.vendorFacts.filter((f) => !f.url.startsWith("https://nvd.nist.gov/")).map((f) => (
              <li key={f.feed}>
                <a href={f.url} {...EXTERNAL} className={LINK}>
                  {f.vendor === PLUGIN_VENDOR ? "The advisory from the researchers who reported it" : <>{f.vendor ?? FEED_LABELS[f.feed]}&apos;s advisory</>}
                </a>
              </li>
            ))}
            {v.vendorLinks.map((url) => (
              <li key={url}>
                <a href={url} {...EXTERNAL} className={LINK}>
                  Vendor information ({new URL(url).hostname.replace(/^www\./, "")})
                </a>
              </li>
            ))}
            <li>
              <a href={`https://nvd.nist.gov/vuln/detail/${v.cveId}`} {...EXTERNAL} className={LINK}>
                {v.cveId} in the US National Vulnerability Database
              </a>
            </li>
            {cisa && (
              <li>
                <a href={`${KEV_CATALOG_URL}?search_api_fulltext=${v.cveId}`} {...EXTERNAL} className={LINK}>
                  {v.cveId} on CISA&apos;s list
                </a>
              </li>
            )}
          </ul>
        </section>
        <p className="mt-8 text-sm text-slatedark/80 dark:text-cybermuted">This page was made automatically from the sources above. We haven&apos;t reviewed it.{v.sources.includes("nvd") && ` ${NVD_NOTICE}`}</p>

        <section aria-labelledby="vuln-cta" className="mt-10 rounded-lg border border-slate-200 p-6 dark:border-cyberborder">
          <h2 id="vuln-cta" className={H2}>
            Hear about the ones that affect you
          </h2>
          <p className="mt-2 text-slatedark/80 dark:text-cybermuted">
            Paid plans check new entries on CISA&apos;s list of exploited flaws against your latest website scan, and email you if there&apos;s a match. We can only match software our scans can see.
          </p>
          <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-2">
            <Link href="/signup" className={buttonVariants()}>
              Start monitoring
            </Link>
            {v.vendor && (
              <Link href={`/threats?vendor=${encodeURIComponent(v.vendor)}#saved-searches`} className={LINK}>
                Follow {v.vendor} by email
              </Link>
            )}
          </div>
        </section>
      </article>
    </div>
  );
}
