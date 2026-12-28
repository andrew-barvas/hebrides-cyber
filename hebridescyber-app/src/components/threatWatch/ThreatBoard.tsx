"use client";

// Threat Watch's customer pages (docs/THREAT-WATCH.md §3.1, §3.2, §13): the
// board of published threats, with the caller's own counts and the threats
// that affect them pinned first (phase 2), and the detail page with "Am I
// affected?" (ExposureTable.tsx). Every value is rendered as text, never
// HTML. The exploit-code signal is yes/no only, and nothing here says a
// customer is "safe".

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { ArrowLeft, ExternalLink, ShieldAlert } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { PageHeader } from "@/components/ui/page-header";
import { Skeleton } from "@/components/ui/skeleton";
import type { CveIntel, ThreatCard } from "@/lib/threatWatch/board";
import { movedText } from "@/lib/threatWatch/likelihoodText";
import { affectsYou } from "@/lib/threatWatch/reasons";
import { AmIAffected, statusSentence } from "./ExposureTable";
import { timeAgo } from "./timeAgo";
import type { CheckRun } from "@/lib/threatWatch/watermark";
import { ThreatTimeline } from "./ThreatTimeline";
import type { ThreatSeverity } from "@/lib/threatWatch/catalogue";
import { cn } from "@/lib/utils";
import { SeverityBadge } from "./badges";

export { SeverityBadge };

export const BOARD_PATH = "/dashboard/threats";

type Load<T> = { state: "loading" } | { state: "ready"; data: T } | { state: "paused"; message: string } | { state: "missing" } | { state: "error"; message: string };

function useThreatApi<T>(url: string, token: string): { load: Load<T>; retry: () => void } {
  const [load, setLoad] = useState<Load<T>>({ state: "loading" });
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
        const body = (await res.json().catch(() => ({}))) as T & { error?: string; code?: string };
        if (cancelled) return;
        if (res.ok) setLoad({ state: "ready", data: body });
        else if (res.status === 503 && body.code === "paused") setLoad({ state: "paused", message: body.error ?? "The threat board is paused." });
        else if (res.status === 404) setLoad({ state: "missing" });
        else setLoad({ state: "error", message: body.error ?? "Something went wrong." });
      } catch {
        if (!cancelled) setLoad({ state: "error", message: "We couldn't reach the server." });
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [url, token, attempt]);
  const retry = useCallback(() => {
    setLoad({ state: "loading" });
    setAttempt((a) => a + 1);
  }, []);
  return { load, retry };
}

const dateFormat = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
export function formatDate(value: string | null): string | null {
  if (!value) return null;
  const d = new Date(value.length === 10 ? `${value}T00:00:00Z` : value);
  return Number.isNaN(d.getTime()) ? value : dateFormat.format(d);
}

/** EPSS as a plain percentage: "97%" or "0.4%". */
export function formatEpss(epss: number): string {
  const pct = epss * 100;
  if (pct >= 99.95) return ">99.9%";
  return `${pct >= 10 ? Math.round(pct) : pct.toFixed(1)}%`;
}

function kevLine(c: CveIntel): string {
  if (c.kevDateAdded) {
    return `On CISA's list of vulnerabilities attackers are exploiting, since ${formatDate(c.kevDateAdded)}${c.kevRansomware ? ", including in ransomware campaigns" : ""}.`;
  }
  return c.intelRefreshedAt ? "Not on CISA's list of vulnerabilities attackers are exploiting." : "CISA's list hasn't been checked yet.";
}

function epssLine(c: CveIntel): string {
  if (c.epss === null) return "No EPSS score yet.";
  const pct = c.epssPercentile === null ? "" : `, higher than ${Math.floor(c.epssPercentile * 100)}% of all scored CVEs`;
  const moved = movedText(c.epss, c.epssMoved);
  return `EPSS ${formatEpss(c.epss)}: the estimated chance of exploitation in the next 30 days${pct}.${moved ? ` ${moved}` : ""}`;
}

function exploitLine(c: CveIntel): string {
  if (c.publicExploit === "yes") return `Public exploit code: yes (first seen ${formatDate(c.publicExploitSeenAt)}).`;
  if (c.publicExploit === "no") return "Public exploit code: none seen in the public indexes we check.";
  return "Public exploit code: not checked yet.";
}

function CveFacts({ cve, compact = false }: { cve: CveIntel; compact?: boolean }) {
  return (
    <div className={cn("text-sm", compact ? "space-y-1" : "space-y-1.5")}>
      <p className="font-mono text-xs font-semibold text-cybertext">{cve.cveId}</p>
      <ul className="space-y-1 text-cybermuted">
        <li>{kevLine(cve)}</li>
        <li>{epssLine(cve)}</li>
        <li>{exploitLine(cve)}</li>
      </ul>
    </div>
  );
}

/** Being exploited now, then most likely to be. A phone's board card shows only the first. */
function worstFirst(cves: CveIntel[]): CveIntel[] {
  return [...cves].sort((a, b) => Number(Boolean(b.kevDateAdded)) - Number(Boolean(a.kevDateAdded)) || (b.epss ?? -1) - (a.epss ?? -1));
}

function BoardSkeleton() {
  return (
    <div className="space-y-4" aria-busy="true" aria-label="Loading threats">
      <Skeleton className="h-40 w-full" />
      <Skeleton className="h-40 w-full" />
    </div>
  );
}

function LoadError({ message, retry }: { message: string; retry: () => void }) {
  return (
    <Alert variant="danger" title="We couldn't load the threat board">
      <p>{message} Nothing about your systems has changed. Try again in a moment.</p>
      <Button variant="secondary" size="sm" className="mt-3" onClick={retry}>
        Try again
      </Button>
    </Alert>
  );
}

/** Shown while the exposure check is overdue: every answer below may be old. */
function LateCheckNotice({ check }: { check?: CheckRun | null }) {
  if (!check?.late) return null;
  return (
    <Alert variant="warning" title="Threat checks are running late">
      {check.lastFinishedAt ? `The last complete check was ${timeAgo(check.lastFinishedAt)}` : "No check has finished yet"}
      {check.failed && ", and the latest attempt had a problem"}. Answers about your systems may be out of date, and newer threats may not have been checked yet.
    </Alert>
  );
}

/** The caller's counts on a board card: "Affects you" first, in words. */
function YourStatusLine({ threat, check }: { threat: ThreatCard; check?: CheckRun | null }) {
  const affected = affectsYou(threat);
  return (
    <div className={cn("rounded-lg border px-3 py-2 text-sm", affected ? "border-danger/40 bg-danger/10" : "border-cyberborder")}>
      <h3 className="font-mono text-xs uppercase tracking-wide text-cybermuted">{affected ? "Affects you" : "Your systems"}</h3>
      <p className={affected ? "font-medium text-cybertext" : "text-cybermuted"}>{statusSentence(threat.yourStatus, threat.checks, check)}</p>
    </div>
  );
}

/** ?account=<owner id> when looking at a team's threats rather than your own. */
const forAccount = (account?: string) => (account ? `?account=${encodeURIComponent(account)}` : "");

function ThreatSummaryCard({ threat, check, account }: { threat: ThreatCard; check?: CheckRun | null; account?: string }) {
  const headingId = `threat-${threat.slug}`;
  const href = `${BOARD_PATH}/${threat.slug}${forAccount(account)}`;
  return (
    <Card role="article" aria-labelledby={headingId} className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <h2 id={headingId} className="text-lg font-semibold text-cybertext">
            <Link href={href} className="rounded-sm hover:text-neon hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-neon">
              {threat.name}
            </Link>
          </h2>
          <p className="font-mono text-xs text-cybermuted">{threat.cves.map((c) => c.cveId).join(", ")}</p>
        </div>
        <SeverityBadge severity={threat.severity} />
      </div>
      <p className="text-sm text-cybertext">{threat.summary}</p>
      <YourStatusLine threat={threat} check={check} />
      <div className="grid gap-4 md:grid-cols-2">
        <div className="space-y-2">
          <h3 className="font-mono text-xs uppercase tracking-wide text-cybermuted">Exploitation</h3>
          {worstFirst(threat.cves).map((c, i) => (
            <div key={c.cveId} className={cn(i > 0 && "max-sm:hidden")}>
              <CveFacts cve={c} compact />
            </div>
          ))}
          {threat.cves.length > 1 && (
            <p className="text-sm text-cybermuted sm:hidden">
              {threat.cves.length === 2 ? "The other CVE is" : `The other ${threat.cves.length - 1} CVEs are`} on the details page.
            </p>
          )}
        </div>
        <div className="space-y-2 max-md:order-first">
          <h3 className="font-mono text-xs uppercase tracking-wide text-cybermuted">The fix</h3>
          <p className="text-sm text-cybertext">{threat.fixText}</p>
        </div>
      </div>
      <div className="flex flex-wrap gap-x-5 gap-y-2 text-sm">
        <Link href={href} className="inline-flex min-h-6 items-center font-medium max-md:min-h-11 text-neon hover:underline" aria-label={`Details for ${threat.name}`}>
          Details and fix steps
        </Link>
        {threat.blogPath && (
          <Link href={threat.blogPath} className="inline-flex min-h-6 items-center font-medium max-md:min-h-11 text-neon hover:underline" aria-label={`Our briefing on ${threat.name}`}>
            Our briefing
          </Link>
        )}
      </div>
    </Card>
  );
}

export function ThreatBoard({ token, account }: { token: string; account?: string }) {
  const { load, retry } = useThreatApi<{ threats: ThreatCard[]; check?: CheckRun | null }>(`/api/threats${forAccount(account)}`, token);
  if (load.state === "loading") return <BoardSkeleton />;
  if (load.state === "paused") return <Alert title="The threat board is paused">{load.message}</Alert>;
  if (load.state === "error" || load.state === "missing") return <LoadError message={load.state === "error" ? load.message : "The board isn't available."} retry={retry} />;
  const { threats, check } = load.data;
  if (threats.length === 0) {
    return (
      <EmptyState
        icon={<ShieldAlert />}
        title="No major threats on the board"
        description="No major threats are on the board right now. We publish one when a serious flaw affects the kind of software small businesses run."
      />
    );
  }
  return (
    <div className="space-y-4">
      <LateCheckNotice check={check} />
      <ul className="space-y-4" aria-label="Major threats, the ones affecting you first, then newest first">
        {threats.map((t) => (
          <li key={t.slug}>
            <ThreatSummaryCard threat={t} check={check} account={account} />
          </li>
        ))}
      </ul>
    </div>
  );
}

function Steps({ steps, ordered }: { steps: ThreatCard["guidance"]["fix"]; ordered: boolean }) {
  const List = ordered ? "ol" : "ul";
  return (
    <List className={cn("space-y-2 pl-5 text-sm text-cybertext", ordered ? "list-decimal" : "list-disc")}>
      {steps.map((s, i) => (
        <li key={i}>
          {s.text}
          {s.linkUrl && (
            <>
              {" "}
              <a href={s.linkUrl} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-neon hover:underline">
                Vendor guidance
                <ExternalLink className="size-3" aria-hidden="true" />
                <span className="sr-only">(opens in a new tab)</span>
              </a>
            </>
          )}
        </li>
      ))}
    </List>
  );
}

const SOURCE_KIND: Record<string, string> = { vendor: "Vendor advisory", cisa: "CISA", ncsc: "NCSC", nvd: "NVD", blog: "Briefing" };

export function ThreatDetail({ token, slug, account }: { token: string; slug: string; account?: string }) {
  const { load, retry } = useThreatApi<{ threat: ThreatCard; check?: CheckRun | null }>(`/api/threats/${encodeURIComponent(slug)}${forAccount(account)}`, token);
  const back = (
    <Link href={`${BOARD_PATH}${forAccount(account)}`} className="inline-flex min-h-6 items-center gap-1.5 text-sm text-neon max-md:min-h-11 hover:underline">
      <ArrowLeft className="size-4" aria-hidden="true" />
      All threats
    </Link>
  );

  if (load.state === "loading") {
    return (
      <div className="space-y-6">
        {back}
        <BoardSkeleton />
      </div>
    );
  }
  if (load.state === "missing") {
    return (
      <div className="space-y-6">
        <PageHeader eyebrow="$ ./threats" title="Threat not found" description="This threat isn't on the board. It may have been taken off, or the link may be wrong." />
        {back}
      </div>
    );
  }
  if (load.state === "paused" || load.state === "error") {
    return (
      <div className="space-y-6">
        <PageHeader eyebrow="$ ./threats" title="Threat Watch" />
        {load.state === "paused" ? <Alert title="The threat board is paused">{load.message}</Alert> : <LoadError message={load.message} retry={retry} />}
        {back}
      </div>
    );
  }

  const t = load.data.threat;
  const facts = [
    t.disclosedAt && `Disclosed ${formatDate(t.disclosedAt)}`,
    `On our board since ${formatDate(t.publishedAt)}`,
    t.version > 1 ? `Updated ${formatDate(t.versionPublishedAt)}` : null,
  ].filter(Boolean);

  return (
    <div className="space-y-6">
      {back}
      <PageHeader eyebrow={`$ ./threats/${t.slug}`} title={t.name} description={facts.join(" · ")} actions={<SeverityBadge severity={t.severity} />} />

      <Card className="space-y-3">
        <CardTitle>What it is</CardTitle>
        <p className="text-sm text-cybertext">{t.summary}</p>
        <h3 className="pt-2 font-mono text-xs uppercase tracking-wide text-cybermuted">What&apos;s affected</h3>
        <p className="text-sm text-cybertext">{t.affectedText}</p>
      </Card>

      <LateCheckNotice check={load.data.check} />
      <AmIAffected token={token} slug={t.slug} status={t.yourStatus} checks={t.checks} check={load.data.check} account={account} />

      <Card className="space-y-3">
        <CardTitle>The fix</CardTitle>
        <p className="text-sm text-cybertext">{t.fixText}</p>
        {t.guidance.fix.length > 0 && <Steps steps={t.guidance.fix} ordered />}
        {t.mitigationText && (
          <>
            <h3 className="pt-2 font-mono text-xs uppercase tracking-wide text-cybermuted">If you can&apos;t update yet</h3>
            <p className="text-sm text-cybertext">{t.mitigationText}</p>
          </>
        )}
      </Card>

      {t.guidance.afterPatch.length > 0 && (
        <Card className="space-y-3">
          <CardTitle>After you update</CardTitle>
          <p className="text-sm text-cybermuted">Updating closes the flaw. It doesn&apos;t undo anything that happened before.</p>
          <Steps steps={t.guidance.afterPatch} ordered={false} />
        </Card>
      )}

      {t.yourStatus && <ThreatTimeline token={token} slug={t.slug} account={account} />}

      <Card className="space-y-4">
        <CardTitle>Exploitation</CardTitle>
        <ul className="grid gap-4 md:grid-cols-2">
          {t.cves.map((c) => (
            <li key={c.cveId}>
              <CveFacts cve={c} />
            </li>
          ))}
        </ul>
      </Card>

      <Card className="space-y-3">
        <CardTitle>Sources</CardTitle>
        <ul className="space-y-2 text-sm">
          {t.sources.map((s) => (
            <li key={s.url}>
              <span className="text-cybermuted">{SOURCE_KIND[s.kind] ?? s.kind}: </span>
              <a href={s.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-neon hover:underline">
                {s.title}
                <ExternalLink className="size-3" aria-hidden="true" />
                <span className="sr-only">(opens in a new tab)</span>
              </a>
            </li>
          ))}
          {t.blogPath && (
            <li>
              <span className="text-cybermuted">Our briefing: </span>
              <Link href={t.blogPath} className="text-neon hover:underline">
                Read our briefing on {t.name}
              </Link>
            </li>
          )}
        </ul>
      </Card>
    </div>
  );
}
