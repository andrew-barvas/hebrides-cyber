"use client";

// Dashboard overview: the whole estate at a glance (src/lib/pulse.ts). The
// scan summary further down is about one site; this is about all of them.
//
// Someone on another account's team can switch to it. Hidden until there is a
// site to show. A failed load, and any part that
// couldn't be read, is said in words: a blank or a zero would read as "fine".
import { useEffect, useId, useState } from "react";
import Link from "next/link";
import { ChevronRight, TriangleAlert } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import { downloadFile } from "@/lib/downloadFile";
import { AccountSelect, useTeamAccounts } from "@/components/threatWatch/AccountPicker";
import type { AttentionItem, AttentionKey, Pulse, PulseCameBack, PulseChange } from "@/lib/pulse";
import type { PulseTrend } from "@/lib/pulseHistory";
import type { Tag } from "@/lib/assetRegister/tags";
import { SECTION_WORDS, SHARED_NOTE, cameBackWords, coverageLines, dayWords, trendWords } from "@/lib/pulseText";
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

const dayOf = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", timeZone: "UTC" });

function CameBack({ back }: { back: PulseCameBack }) {
  return (
    <details className="group/back mt-3 text-sm text-cybertext">
      <summary className="flex min-h-11 cursor-pointer items-center gap-3 hover:text-neon">
        <ChevronRight className="size-4 shrink-0 text-cybermuted transition-transform group-open/back:rotate-90" aria-hidden="true" />
        {cameBackWords(back.count, 7)}
      </summary>
      <p className="pb-2 text-cybermuted">The fix may not have held, or something may have undone it. Sometimes a scan just missed it once.</p>
      <ul aria-label="Came back" className="space-y-1 pb-2 text-cybermuted">
        {back.items.map((i) => (
          <li key={`${i.host} ${i.checkId}`} className="break-words">
            {`${i.title} (${i.severity}), ${i.host}: gone on ${dayOf(i.goneAt)}, back on ${dayOf(i.backAt)}`}
          </li>
        ))}
      </ul>
      {back.count > back.items.length && <p className="pb-2 text-cybermuted">And {back.count - back.items.length} more.</p>}
    </details>
  );
}

function AttentionRow({ item, href }: { item: AttentionItem; href: string | null }) {
  const row = "flex min-h-11 items-center gap-3 py-2 text-sm text-cybertext";
  const inside = (
    <>
      <TriangleAlert className={cn("size-4 shrink-0", URGENT.has(item.key) ? "text-danger" : "text-warning")} aria-hidden="true" />
      <span className="min-w-0 flex-1">
        <strong className="tabular-nums">{item.count}</strong> {item.text}
      </span>
    </>
  );
  if (!href) return <div className={row}>{inside}</div>;
  return (
    <Link href={href} className={cn(row, "hover:text-neon")}>
      {inside}
      <ChevronRight className="size-4 shrink-0 text-cybermuted" aria-hidden="true" />
    </Link>
  );
}

const joined = (parts: Array<string | false | null>) => parts.filter(Boolean).join(", ");

type PanelData = Pulse & { trend?: PulseTrend | null; tags?: Tag[] };
const UNTAGGED = "none"; // pulseTags.ts, which only the server can load

/** Only these pages can open another account; the rest would show your own. */
const forAccount = (href: string, account: string): string | null => {
  if (!account) return href;
  return /^\/dashboard\/(findings|threats)(?=\?|$)/.test(href) ? `${href}${href.includes("?") ? "&" : "?"}account=${encodeURIComponent(account)}` : null;
};

export default function PulsePanel({ token }: { token: string | null }) {
  const [answer, setAnswer] = useState<{ account: string; tag: string; pulse: PanelData | "error" } | null>(null);
  const [chosenTag, setChosenTag] = useState<{ account: string; id: string } | null>(null);
  const [choices, setChoices] = useState<{ account: string; tags: Tag[] } | null>(null);
  const tagId = useId();
  const [picked, setPicked] = useState<string | null>(null);
  const [ownEmpty, setOwnEmpty] = useState(false);
  const teams = useTeamAccounts(token);
  // Someone with no sites of their own opens on a team's account, not an empty page.
  const account = picked ?? (ownEmpty ? (teams[0]?.ownerId ?? "") : "");
  // Another account has its own tags, so changing account drops the choice.
  const tag = chosenTag?.account === account ? chosenTag.id : "";
  const tags = choices?.account === account ? choices.tags : [];
  const [pdf, setPdf] = useState<{ account: string; state: "busy" | "failed" } | null>(null);

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    const query = new URLSearchParams({ ...(account && { account }), ...(tag && { tag }) }).toString();
    fetch(`/api/pulse${query && `?${query}`}`, { headers: { Authorization: `Bearer ${token}` } })
      .then(async (res) => (res.ok ? ((await res.json()) as PanelData) : ("error" as const)))
      .catch(() => "error" as const)
      .then((next) => {
        if (cancelled) return;
        setAnswer({ account, tag, pulse: next });
        if (next !== "error") setChoices({ account, tags: next.tags ?? [] });
        if (!account && !tag && next !== "error" && next.sites?.monitored === 0) setOwnEmpty(true);
      });
    return () => {
      cancelled = true;
    };
  }, [token, account, tag]);

  const pulse = answer?.account === account && answer.tag === tag ? answer.pulse : null;
  const shown = pulse && pulse !== "error" && (tag || pulse.sites?.monitored !== 0) ? pulse : null;
  if (!answer || (!shown && pulse !== "error" && teams.length === 0 && tags.length === 0)) return null;
  const pdfState = pdf?.account === account ? pdf.state : null;

  // The header stays put while the body changes: replacing the chooser would
  // drop keyboard focus on every switch.
  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle as="h2">pulse</CardTitle>
          <CardDescription className="mt-1">{tag === UNTAGGED ? "Only what has no tag, from the latest scan of each site." : tag ? "Only what carries the chosen tag, from the latest scan of each site." : account ? "All of this account's monitored sites together, from the latest scan of each." : "All your monitored sites together, from the latest scan of each."}</CardDescription>
        </div>
        {/* min-w-0 max-w-full: a long email in the list would otherwise widen the whole page on a phone. */}
        <div className="flex min-w-0 max-w-full flex-wrap items-center gap-3">
          <AccountSelect teams={teams} account={account} onPick={setPicked} />
          {tags.length > 0 && (
            <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2">
              <Label htmlFor={tagId}>Tag</Label>
              <select
                id={tagId}
                value={tag}
                onChange={(e) => setChosenTag({ account, id: e.target.value })}
                className="h-8 min-w-0 max-w-full rounded-md max-md:h-11 border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40"
              >
                <option value="">Everything</option>
                {tags.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
                <option value={UNTAGGED}>No tag</option>
              </select>
            </div>
          )}
          {shown && !tag && (
            <Button
              size="sm"
              variant="secondary"
              disabled={!token || pdfState === "busy"}
              onClick={() => {
                if (!token) return;
                setPdf({ account, state: "busy" });
                void downloadFile(`/api/pulse/summary-pdf${account ? `?account=${encodeURIComponent(account)}` : ""}`, token, "security-summary.pdf").then((ok) =>
                  // Another account may be on screen by now; this answer isn't about it.
                  setPdf((now) => (now?.account === account ? (ok ? null : { account, state: "failed" }) : now))
                );
              }}
            >
              One-page summary (PDF)
            </Button>
          )}
        </div>
      </CardHeader>
      {pdfState === "failed" && (
        <p role="alert" className="mb-3 text-sm text-danger">
          The summary couldn&apos;t be downloaded. Try again in a minute.
        </p>
      )}
      {shown ? (
        <PulseBody pulse={shown} account={account} />
      ) : pulse === "error" ? (
        <Alert variant="warning" title="Couldn't load your summary">
          Refresh to try again. The sections below still work.
        </Alert>
      ) : (
        <p role="status" className="text-sm text-cybermuted">
          {!pulse ? "Loading…" : account ? "This account isn't monitoring any sites." : "You aren't monitoring any sites of your own."}
        </p>
      )}
    </Card>
  );
}

function PulseBody({ pulse, account }: { pulse: PanelData; account: string }) {
  const { sites, findings, certificates, uptime, tests, change, cameBack, timeToFix, assets, attention, couldNotCheck, trend } = pulse;

  const notSeen = (assets?.byKind ?? []).reduce((n, k) => n + (k.seenRecently === null ? 0 : k.known - k.seenRecently), 0);
  const unknownCerts = certificates?.unknown ?? 0;
  // Only say "nothing urgent" when everything we looked at was read, in full.
  const allRead = !pulse.shared && !pulse.filtered && couldNotCheck.length === 0 && findings?.complete === true && unknownCerts === 0 && (uptime?.notKnown ?? 0) === 0;

  return (
    <>
      {attention.length > 0 ? (
        <ul aria-label="Needs attention" className="divide-y divide-cyberborder">
          {attention.map((item) => (
            <li key={item.key}>
              <AttentionRow item={item} href={forAccount(item.href, account)} />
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
      {pulse.filtered && <p className="mt-3 text-sm text-cybermuted">The pages these link to show everything. Penetration tests can&apos;t be split by tag, so they&apos;re left out.</p>}
      {pulse.shared && <p className="mt-3 text-sm text-cybermuted">{SHARED_NOTE}</p>}
      {findings && !findings.complete && <p className="mt-3 text-sm text-warning">Some open findings couldn&apos;t be read, so the finding counts are minimums.</p>}

      {change && <WeekChange change={change} />}
      {cameBack && cameBack.count > 0 && <CameBack back={cameBack} />}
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
        {assets && assets.known > 0 && <Figure label="Assets known" value={String(assets.known)} hint={notSeen > 0 ? `${notSeen} not seen recently` : "in the asset list"} />}
        {uptime && <Figure label="Sites down" value={String(uptime.down)} hint={`of ${uptime.monitored} watched for uptime${uptime.notKnown > 0 ? `, ${uptime.notKnown} not known` : ""}`} />}
        {tests && <Figure label="Penetration tests" value={String(tests.active)} hint="authorised or under way" />}
      </dl>
      {assets && assets.known > 0 && (
        <details className="group/seen mt-3 text-sm text-cybertext">
          <summary className="flex min-h-11 cursor-pointer items-center gap-3 hover:text-neon">
            <ChevronRight className="size-4 shrink-0 text-cybermuted transition-transform group-open/seen:rotate-90" aria-hidden="true" />
            How much of the asset list we&apos;ve seen
          </summary>
          <ul className="space-y-1 pb-2 text-cybermuted">
            {coverageLines(assets).map((line) => (
              <li key={line}>{line}</li>
            ))}
          </ul>
        </details>
      )}
    </>
  );
}
