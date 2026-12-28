"use client";

// The Site health part of a scan report: speed, outside sources and
// accessibility, from the visits every scan makes (scanners/siteHealth.ts).
// The rest of its parts are in SiteHealthParts.tsx.
// Owner's report only: the public share view never receives raw results.
import { useState } from "react";
import { ExternalLink } from "lucide-react";
import { Basics, MainContent, NotThere, Note, Phone, Savings, Smoothness, Timeline, plural } from "@/components/SiteHealthParts";
import { ColumnChart } from "@/components/charts/ColumnChart";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { StatCard } from "@/components/ui/stat-card";
import { ACCESSIBILITY_IMPACTS, brokenLinks, formatBytes, formatMs, speedRating, type AccessibilityImpact, type SiteHealth, type SpeedPoint } from "@/lib/siteHealth";
import { cn } from "@/lib/utils";

const SHOWN = 5;
const IMPACT: Record<AccessibilityImpact, { label: string; tone: string }> = {
  critical: { label: "Critical", tone: "border-danger/40 text-danger" },
  serious: { label: "Serious", tone: "border-warning/40 text-warning" },
  moderate: { label: "Moderate", tone: "border-cyberborder text-cybertext" },
  minor: { label: "Minor", tone: "border-cyberborder text-cybermuted" },
};
const rank = (impact: AccessibilityImpact | null) => (impact ? ACCESSIBILITY_IMPACTS.indexOf(impact) : ACCESSIBILITY_IMPACTS.length);

function Part({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="border-t border-cyberborder pt-5">
      <h3 className="mb-3 text-sm font-semibold text-cybertext">{title}</h3>
      {children}
    </section>
  );
}

function Speed({ speed, history }: { speed: SiteHealth["speed"]; history: SpeedPoint[] }) {
  if (!speed) return <Note>We couldn&apos;t time the page on this scan.</Note>;
  const rating = speedRating(speed.largestPaintMs);
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <StatCard label="Main content shown" value={formatMs(speed.largestPaintMs)} tone={rating?.tone} hint={rating?.text} className="p-4" />
        <StatCard label="Server answered" value={formatMs(speed.firstResponseMs)} hint="Before anything can be shown" className="p-4" />
        <StatCard label="Finished loading" value={formatMs(speed.loadMs)} hint="Everything the page waits for" className="p-4" />
        <StatCard label="Page size" value={formatBytes(speed.bytes)} hint={`${plural(speed.requests, "file")} downloaded`} className="p-4" />
        <Smoothness speed={speed} />
      </div>
      <MainContent main={speed.mainContent} />
      {history.length >= 2 && (
        <ColumnChart
          title="Seconds until the main content is shown, each scan"
          unit="Scan"
          parts={[{ key: "s", label: "Seconds", tone: "plain" }]}
          columns={history.map((p) => ({ key: p.date, label: new Date(p.date).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" }), values: { s: Math.round(p.ms / 100) / 10 } }))}
        />
      )}
      <Note>Timed on one visit by our scanner, with nothing saved from an earlier visit. Your visitors&apos; times depend on their device, their connection and where they are.</Note>
    </div>
  );
}

function Outside({ outside, pageBytes }: { outside: SiteHealth["outside"]; pageBytes: number | null }) {
  if (!outside) return <Note>We couldn&apos;t see what the page loaded on this scan.</Note>;
  if (outside.total === 0) return <Note>The page loaded nothing from other companies&apos; addresses.</Note>;
  const known = outside.sources.length === outside.total && outside.sources.every((s) => s.bytes !== null) ? outside.sources.reduce((n, s) => n + (s.bytes ?? 0), 0) : null;
  const share = known !== null && pageBytes ? Math.round((known / pageBytes) * 100) : null;
  return (
    <div className="space-y-3">
      <p className="text-sm text-cybertext">
        The page loads files from {outside.total === 1 ? "1 outside address" : `${outside.total} outside addresses`}
        {share !== null && `, ${share}% of its size`}. Each one can slow it down.
      </p>
      <ul className="divide-y divide-cyberborder/60 text-xs">
        {outside.sources.map((s) => (
          <li key={s.host} className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1 py-2">
            <span className="min-w-0 break-all font-mono text-cybertext">{s.host}</span>
            <span className="tabular-nums text-cybermuted">
              {plural(s.requests, "file")}
              {s.scripts > 0 && `, ${s.scripts === s.requests ? (s.scripts === 1 ? "a script" : "all scripts") : `${s.scripts} of them scripts`}`}
              {" · "}
              {s.bytes === null ? "Size unknown" : formatBytes(s.bytes)}
              {s.slowestMs !== null && ` · slowest took ${formatMs(s.slowestMs)}`}
            </span>
          </li>
        ))}
      </ul>
      {outside.total > outside.sources.length && (
        <Note>
          Showing the largest {outside.sources.length} of {outside.total}.
        </Note>
      )}
    </div>
  );
}

function Accessibility({ accessibility }: { accessibility: SiteHealth["accessibility"] }) {
  const [all, setAll] = useState(false);
  if (!accessibility) return <Note>We couldn&apos;t run the accessibility rules on this scan.</Note>;
  const issues = [...accessibility.issues].sort((a, b) => rank(a.impact) - rank(b.impact) || b.count - a.count);
  return (
    <div className="space-y-3">
      <p className="text-sm text-cybertext">
        {issues.length === 0
          ? `None of the ${accessibility.rules} rules that apply to this page found a problem.`
          : `${plural(issues.length, "problem")} that can stop people with a disability using the page, from the ${accessibility.rules} rules that apply to it.`}
      </p>
      {issues.length > 0 && (
        <ul className="space-y-2">
          {(all ? issues : issues.slice(0, SHOWN)).map((i) => {
            const impact = IMPACT[i.impact ?? "minor"];
            return (
              <li key={i.id} className="rounded-lg border border-cyberborder bg-cyberbg/50 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  {i.impact && <span className={cn("rounded-sm border px-1.5 py-0.5 text-[10px] font-medium", impact.tone)}>{impact.label}</span>}
                  <span className="text-sm font-medium text-cybertext">{i.help}</span>
                </div>
                <div className="mt-1 flex flex-wrap items-center justify-between gap-x-4 text-xs text-cybermuted">
                  <p>
                    {plural(i.count, "place")}
                    {i.examples.length > 0 && (
                      <>
                        , such as <code className="break-all font-mono text-cybertext">{i.examples[0]}</code>
                      </>
                    )}
                  </p>
                  {i.helpUrl && (
                    <a href={i.helpUrl} target="_blank" rel="noopener noreferrer" className="inline-flex min-h-11 items-center gap-1 text-neon underline underline-offset-2 sm:min-h-0">
                      How to fix it<span className="sr-only">: {i.help} (opens in a new tab)</span>
                      <ExternalLink className="h-3 w-3" aria-hidden="true" />
                    </a>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      )}
      {issues.length > SHOWN && (
        <Button size="sm" variant="ghost" aria-expanded={all} onClick={() => setAll((v) => !v)} className="print:hidden">
          {all ? "Show fewer" : `Show all ${issues.length}`}
        </Button>
      )}
      <Note>Automatic rules (axe-core, for WCAG 2.2 levels A and AA) find only some accessibility problems. A person needs to check the rest, so this isn&apos;t proof that a page meets the standard.</Note>
    </div>
  );
}

/** `crawl`: the scan's crawl result, for the links between the site's pages. */
export function SiteHealthSection({ health, history, crawl }: { health: SiteHealth | undefined; history: SpeedPoint[]; crawl?: unknown }) {
  if (!health) return null; // older scan, or the page answered with an error
  // undefined: a scan from before the part existed, so there is nothing to say about it.
  const { phone, savings, timeline, missing, basics } = health;
  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle>site health</CardTitle>
          <CardDescription className="mt-1">How the page loads and how usable it is, seen while scanning it. This doesn&apos;t change your security score.</CardDescription>
        </div>
      </CardHeader>
      <div className="space-y-6">
        <Part title="Speed">
          <Speed speed={health.speed} history={history} />
        </Part>
        {phone !== undefined && (
          <Part title="On a phone">
            <Phone speed={phone} />
          </Part>
        )}
        {savings !== undefined && (
          <Part title="What would make it faster">
            <Savings savings={savings} />
          </Part>
        )}
        {timeline !== undefined && (
          <Part title="How it loaded">
            <Timeline timeline={timeline} />
          </Part>
        )}
        <Part title="Loaded from elsewhere">
          <Outside outside={health.outside} pageBytes={health.speed?.bytes ?? null} />
        </Part>
        <Part title="Accessibility">
          <Accessibility accessibility={health.accessibility} />
        </Part>
        {missing !== undefined && (
          <Part title="Broken links and missing files">
            <NotThere missing={missing} links={brokenLinks(crawl)} />
          </Part>
        )}
        {basics !== undefined && (
          <Part title="Search engines and sharing">
            <Basics basics={basics} />
          </Part>
        )}
      </div>
    </Card>
  );
}
