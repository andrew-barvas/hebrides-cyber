"use client";

// Dashboard overview: the whole estate at a glance (src/lib/pulse.ts). The
// scan summary further down is about one site; this is about all of them.
//
// Hidden until the account monitors a site. A failed load, and any part that
// couldn't be read, is said in words: a blank or a zero would read as "fine".
import { useEffect, useState } from "react";
import Link from "next/link";
import { ChevronRight, TriangleAlert } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { downloadFile } from "@/lib/downloadFile";
import type { AttentionKey, Pulse, PulseChange } from "@/lib/pulse";
import type { PulseTrend } from "@/lib/pulseHistory";
import { SECTION_WORDS, dayWords, trendWords } from "@/lib/pulseText";
import { cn } from "@/lib/utils";

const URGENT: ReadonlySet<AttentionKey> = new Set(["exploited", "threats", "certs_expired", "sites_down", "overdue", "critical"]);

function Figure({ label, value, hint, more }: { label: string; value: string; hint: string; more?: string }) {
  return (
    <div>
      <dt className="text-xs uppercase tracking-wide text-cybermuted">{label}</dt>
      <dd className="text-2xl font-bold tabular-nums text-cybertext">{value}</dd>
      <dd className="text-xs text-cybermuted">{hint}</dd>
      {more && <dd className="text-xs text-cybermuted">{more}</dd>}
    </div>
  );
}

function WeekChange({ change }: { change: PulseChange }) {
  const total = change.found + change.fixed;
  if (total === 0) return <p className="mt-3 text-sm text-cybermuted">Nothing found or fixed in the last 7 days.</p>;
  return (
    <details className="group/change mt-3 text-sm text-cybertext">
      <summary className="flex min-h-11 cursor-pointer items-center gap-3 hover:text-neon">
        <ChevronRight className="size-4 shrink-0 text-cybermuted transition-transform group-open/change:rotate-90" aria-hidden="true" />
        {`${change.found} found, ${change.fixed} fixed in the last 7 days`}
      </summary>
      <ul aria-label="What changed" className="space-y-1 pb-2 text-cybermuted">
        {change.events.map((e) => (
          <li key={`${e.kind} ${e.host} ${e.checkId}`} className="break-words">
            {`${e.kind === "found" ? "Found" : "Fixed"}: ${e.title} (${e.severity}), ${e.host}`}
          </li>
        ))}
      </ul>
      {total > change.events.length && <p className="pb-2 text-cybermuted">And {total - change.events.length} more.</p>}
    </details>
  );
}

const joined = (parts: Array<string | false | null>) => parts.filter(Boolean).join(", ");

type PanelData = Pulse & { trend?: PulseTrend | null };

export default function PulsePanel({ token }: { token: string | null }) {
  const [pulse, setPulse] = useState<PanelData | "error" | null>(null);
  const [pdf, setPdf] = useState<"idle" | "busy" | "failed">("idle");

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    fetch("/api/pulse", { headers: { Authorization: `Bearer ${token}` } })
      .then(async (res) => (res.ok ? ((await res.json()) as PanelData) : ("error" as const)))
      .catch(() => "error" as const)
      .then((next) => {
        if (!cancelled) setPulse(next);
      });
    return () => {
      cancelled = true;
    };
  }, [token]);

  if (!pulse) return null;
  if (pulse === "error") {
    return (
      <Alert variant="warning" title="Couldn't load your summary">
        Refresh to try again. The sections below still work.
      </Alert>
    );
  }
  const { sites, findings, certificates, uptime, tests, change, timeToFix, assets, attention, couldNotCheck, trend } = pulse;
  if (sites?.monitored === 0) return null;

  const notSeen = (assets?.byKind ?? []).reduce((n, k) => n + (k.seenRecently === null ? 0 : k.known - k.seenRecently), 0);
  const unknownCerts = certificates?.unknown ?? 0;
  // Only say "nothing urgent" when everything we looked at was read, in full.
  const allRead = couldNotCheck.length === 0 && findings?.complete === true && unknownCerts === 0 && (uptime?.notKnown ?? 0) === 0;

  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle as="h2">pulse</CardTitle>
          <CardDescription className="mt-1">All your monitored sites together, from the latest scan of each.</CardDescription>
        </div>
        <Button
          size="sm"
          variant="secondary"
          disabled={!token || pdf === "busy"}
          onClick={() => {
            if (!token) return;
            setPdf("busy");
            void downloadFile("/api/pulse/summary-pdf", token, "security-summary.pdf").then((ok) => setPdf(ok ? "idle" : "failed"));
          }}
        >
          One-page summary (PDF)
        </Button>
      </CardHeader>
      {pdf === "failed" && (
        <p role="alert" className="mb-3 text-sm text-danger">
          The summary couldn&apos;t be downloaded. Try again in a minute.
        </p>
      )}

      {attention.length > 0 ? (
        <ul aria-label="Needs attention" className="divide-y divide-cyberborder">
          {attention.map((item) => (
            <li key={item.key}>
              <Link href={item.href} className="group flex min-h-11 items-center gap-3 py-2 text-sm text-cybertext hover:text-neon">
                <TriangleAlert className={cn("size-4 shrink-0", URGENT.has(item.key) ? "text-danger" : "text-warning")} aria-hidden="true" />
                <span className="min-w-0 flex-1">
                  <strong className="tabular-nums">{item.count}</strong> {item.text}
                </span>
                <ChevronRight className="size-4 shrink-0 text-cybermuted" aria-hidden="true" />
              </Link>
            </li>
          ))}
        </ul>
      ) : allRead ? (
        <p className="text-sm text-cybertext">Nothing urgent in what we checked.</p>
      ) : (
        <p className="text-sm text-cybertext">Nothing urgent in the parts we could check.</p>
      )}

      {couldNotCheck.length > 0 && (
        <p role="status" className="mt-3 text-sm text-warning">
          We couldn&apos;t check {couldNotCheck.map((s) => SECTION_WORDS[s]).join(", ")} just now. Refresh to try again.
        </p>
      )}
      {findings && !findings.complete && <p className="mt-3 text-sm text-warning">Some open findings couldn&apos;t be read, so the finding counts are minimums.</p>}

      {change && <WeekChange change={change} />}
      {trend && findings?.complete && <p className="mt-3 text-sm text-cybermuted">{trendWords(findings.open, trend)}</p>}

      <dl className="mt-4 grid grid-cols-2 gap-4 border-t border-cyberborder pt-4 lg:grid-cols-4">
        {sites && (
          <Figure
            label="Sites monitored"
            value={String(sites.monitored)}
            hint={sites.foundNotMonitored > 0 ? `${sites.foundNotMonitored} more hostname${sites.foundNotMonitored === 1 ? "" : "s"} found, not monitored` : `${sites.checkedRecently} scanned in the last 14 days`}
          />
        )}
        {findings && <Figure label="Open findings" value={`${findings.open}${findings.complete ? "" : "+"}`} hint={joined([`${findings.critical} critical`, `${findings.high} high`, findings.inProgress > 0 && `${findings.inProgress} being fixed`])} />}
        {certificates && (
          <Figure label="Certificates to renew" value={String(certificates.expired + certificates.expiringSoon)} hint={unknownCerts > 0 ? `${unknownCerts} site${unknownCerts === 1 ? "" : "s"} not known` : "expired, or within 30 days"} />
        )}
        {timeToFix && timeToFix.medianDays !== null && (
          <Figure
            label="Time to fix"
            value={dayWords(timeToFix.medianDays)}
            hint={`middle of ${timeToFix.cases} fix${timeToFix.cases === 1 ? "" : "es"} in ${timeToFix.days} days`}
            more={joined(
              (["critical", "high"] as const).map((s) => {
                const t = timeToFix.bySeverity[s];
                return t.medianDays !== null && `${s}: ${dayWords(t.medianDays).toLowerCase()} (${t.cases})`;
              })
            )}
          />
        )}
        {assets && assets.known > 0 && <Figure label="Assets known" value={String(assets.known)} hint={notSeen > 0 ? `${notSeen} not seen recently` : "in your asset list"} />}
        {uptime && <Figure label="Sites down" value={String(uptime.down)} hint={`of ${uptime.monitored} watched for uptime${uptime.notKnown > 0 ? `, ${uptime.notKnown} not known` : ""}`} />}
        {tests && <Figure label="Penetration tests" value={String(tests.active)} hint="authorised or under way" />}
      </dl>
    </Card>
  );
}
