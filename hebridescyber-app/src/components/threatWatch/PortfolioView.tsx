"use client";

// Every client's threats on one page (docs/THREAT-WATCH.md §18 phase 6): who
// is exposed or overdue, worst first, then threat by threat with each
// client's answer, then how long fixes took. Read only: every link opens the
// client's own threat page, where your role there decides what you can do.
// Tables stack into cards below sm (the mobile table pattern). What couldn't
// be read says Couldn't check, never 0.

import Link from "next/link";
import { useEffect, useState } from "react";
import { ChevronDown, Download, ShieldAlert } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardTitle } from "@/components/ui/card";
import { EmptyState } from "@/components/ui/empty-state";
import { Skeleton } from "@/components/ui/skeleton";
import { StatCard } from "@/components/ui/stat-card";
import { cellAnswer, COULDNT_CHECK, countText, NOT_CHECKED_YET, ON_PRO, overdueText, roleText, tallyText, tallyThreat, type Portfolio, type PortfolioClient, type PortfolioMetricsView, type PortfolioThreat } from "@/lib/threatWatch/portfolioView";
import { durationText, type PooledMetrics } from "@/lib/threatWatch/timeline";
import { cn } from "@/lib/utils";
import { SeverityBadge, VerdictBadge } from "./badges";
import { PortfolioSchedules } from "./PortfolioSchedules";

const PATH = "/dashboard/threats";
const API = "/api/threats/portfolio";
const cell = "block py-1.5 align-top sm:table-cell sm:px-3 sm:py-2 before:mr-2 before:font-mono before:text-[11px] before:uppercase before:tracking-wide before:text-cybermuted before:content-[attr(data-label)] sm:before:hidden";
const link = "inline-flex min-h-6 items-center font-medium max-md:min-h-11 text-neon hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-neon";

/** The client's own board, or one threat on it. Your own account needs no ?account=. */
const hrefFor = (c: PortfolioClient, slug = "") => `${PATH}${slug && `/${slug}`}${c.own ? "" : `?account=${encodeURIComponent(c.ownerId)}`}`;

type Load<T> = { state: "loading" } | { state: "ready"; data: T } | { state: "paused"; message: string } | { state: "error"; message: string };

function useGet<T>(url: string, token: string): { load: Load<T>; retry: () => void } {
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
        else setLoad({ state: body.code === "paused" ? "paused" : "error", message: body.error ?? "Something went wrong." });
      } catch {
        if (!cancelled) setLoad({ state: "error", message: "We couldn't reach the server." });
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [url, token, attempt]);
  return {
    load,
    retry: () => {
      setLoad({ state: "loading" });
      setAttempt((a) => a + 1);
    },
  };
}

function Head({ columns }: { columns: readonly string[] }) {
  return (
    <thead className="hidden border-b border-cyberborder font-mono text-xs uppercase tracking-wide text-cybermuted sm:table-header-group">
      <tr>
        {columns.map((c) => (
          <th key={c} scope="col" className="px-3 py-2 font-normal">
            {c}
          </th>
        ))}
      </tr>
    </thead>
  );
}

/** A count, or the words for why there isn't one, which stay quieter than a number. */
function Count({ text, tone }: { text: string; tone?: "danger" | "warning" }) {
  const n = Number(text);
  return <span className={cn(Number.isNaN(n) ? "text-cybermuted" : "font-semibold tabular-nums", n > 0 && tone === "danger" && "text-danger", n > 0 && tone === "warning" && "text-warning")}>{text}</span>;
}

const ROW = "block border-b border-cyberborder py-2 text-cybertext sm:table-row sm:py-0";

function ClientsTable({ clients }: { clients: PortfolioClient[] }) {
  return (
    <Card className="space-y-3">
      <CardTitle>Accounts</CardTitle>
      <table className="block w-full text-left text-sm sm:table">
        <caption className="sr-only">Each account you can see, the ones that need attention first</caption>
        <Head columns={["Account", "Exposed", "Possibly exposed", "Couldn't check", "Overdue", "Open"]} />
        <tbody className="block sm:table-row-group">
          {clients.map((c) => (
            <tr key={c.ownerId} className={ROW}>
              <td className={cell} data-label="Account">
                <span className="font-medium wrap-anywhere">{c.label}</span>
                {!c.own && <span className="block text-xs text-cybermuted">{roleText(c)}</span>}
                {(c.totals?.checked ?? 0) > 0 && c.totals!.unchecked > 0 && (
                  <span className="block text-xs text-cybermuted">
                    {c.totals!.unchecked} {c.totals!.unchecked === 1 ? "threat" : "threats"} not checked yet
                  </span>
                )}
              </td>
              <td className={cell} data-label="Exposed">
                <Count text={countText(c, (t) => t.exposed)} tone="danger" />
              </td>
              <td className={cell} data-label="Possibly exposed">
                <Count text={countText(c, (t) => t.possibly)} tone="warning" />
              </td>
              <td className={cell} data-label="Couldn't check">
                <Count text={countText(c, (t) => t.couldntCheck + t.checkFailed)} />
              </td>
              <td className={cell} data-label="Overdue">
                <Count text={overdueText(c)} tone="danger" />
              </td>
              <td className={cell}>
                {c.access === "none" ? (
                  <span className="text-cybermuted">Nothing to open</span>
                ) : (
                  <Link href={hrefFor(c)} className={link} aria-label={`Threats for ${c.label}`}>
                    Threats
                  </Link>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="text-xs text-cybermuted">Numbers are assets, not threats. Couldn&apos;t check includes assets whose latest check failed. Overdue is past the fix deadline and not confirmed fixed; an accepted risk isn&apos;t counted until it runs out.</p>
    </Card>
  );
}

function ThreatRow({ threat, clients }: { threat: PortfolioThreat; clients: PortfolioClient[] }) {
  const [open, setOpen] = useState(false);
  const panelId = `clients-${threat.slug}`;
  return (
    <li className="space-y-3 border-b border-cyberborder py-4 last:border-b-0">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <h3 className="font-semibold text-cybertext">{threat.name}</h3>
          <p className="text-sm text-cybermuted">{tallyText(threat, tallyThreat(threat, clients))}</p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <SeverityBadge severity={threat.severity} />
          <button type="button" aria-expanded={open} aria-controls={panelId} aria-label={`Accounts for ${threat.name}`} onClick={() => setOpen((o) => !o)} className={cn(link, "gap-1 text-sm")}>
            Accounts
            <ChevronDown className={cn("size-4 transition-transform", open && "rotate-180")} aria-hidden="true" />
          </button>
        </div>
      </div>
      {/* Always in the page, so aria-controls has something to point at. */}
      <div id={panelId} hidden={!open}>
        {open && (
          <table className="block w-full text-left text-sm sm:table">
            <caption className="sr-only">How {threat.name} affects each account</caption>
            <Head columns={["Account", "Answer", "Exposed", "Overdue", "Open"]} />
            <tbody className="block sm:table-row-group">
              {clients.map((c) => {
                const { answer, text } = cellAnswer(c, threat);
                return (
                  <tr key={c.ownerId} className={ROW}>
                    <td className={cn(cell, "font-medium wrap-anywhere")} data-label="Account">
                      {c.label}
                    </td>
                    <td className={cell} data-label="Answer">
                      {answer === "none" ? <span className="text-cybermuted">{text}</span> : <VerdictBadge verdict={answer} label={text} />}
                    </td>
                    <td className={cell} data-label="Exposed">
                      <Count text={c.countsRead && c.cells[threat.slug] ? String(c.cells[threat.slug].exposed) : text} tone="danger" />
                    </td>
                    <td className={cell} data-label="Overdue">
                      <Count text={overdueText(c, threat)} tone="danger" />
                    </td>
                    <td className={cell}>
                      {c.access !== "none" && (
                        <Link href={hrefFor(c, threat.slug)} className={link} aria-label={`Details: ${threat.name} for ${c.label}`}>
                          Details
                        </Link>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </li>
  );
}

const timeText = (ms: number | null, none: string) => (ms === null ? none : ms === 0 ? "Alerted first" : durationText(ms));
const alertText = (m: PooledMetrics) => timeText(m.medianTimeToAlertMs, "No alert sent");
const fixText = (m: PooledMetrics) => (m.medianTimeToFixMs === null ? "None confirmed yet" : durationText(m.medianTimeToFixMs));

function Metrics({ token }: { token: string }) {
  const { load, retry } = useGet<{ metrics: PortfolioMetricsView }>(`${API}/metrics`, token);
  if (load.state === "loading") return <Skeleton className="h-40 w-full" />;
  if (load.state !== "ready") {
    return (
      <Card className="space-y-2">
        <CardTitle>How quickly fixes happen</CardTitle>
        <p className="text-sm text-cybermuted">We couldn&apos;t load the fix times. The counts above aren&apos;t affected.</p>
        <Button variant="secondary" size="sm" onClick={retry}>
          Try again
        </Button>
      </Card>
    );
  }
  const { clients, clientsRead, overall } = load.data.metrics;
  const unread = clients.filter((c) => c.state === "unread").length;
  const tiles: Array<[string, string]> = overall
    ? [
        ["From CISA listing it, or us publishing it, to our first alert, typically", alertText(overall)],
        ["From our alert to a confirmed fix, typically", fixText(overall)],
        ["Confirmed fixed", `${overall.fixed} of ${overall.total}`],
        ["Fixed within 14 days of us finding it", `${overall.within14} of ${overall.total}`],
      ]
    : [];
  return (
    <Card className="space-y-4">
      <CardTitle>How quickly fixes happen</CardTitle>
      <p className="text-sm text-cybermuted">Across every account we could read, for threats open in the last year.</p>
      {!clientsRead && <p className="text-sm text-warning">We couldn&apos;t read the list of accounts you can see, so these are your own fix times only.</p>}
      {unread > 0 && (
        <p className="text-sm text-warning">
          {unread} {unread === 1 ? "account" : "accounts"} couldn&apos;t be read, so {unread === 1 ? "it isn't" : "they aren't"} in these totals.
        </p>
      )}
      {overall && overall.total > 0 && (
        <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {tiles.map(([label, value]) => (
            <div key={label} className="rounded-md border border-cyberborder px-3 py-2">
              <dt className="text-xs text-cybermuted">{label}</dt>
              <dd className="text-lg font-semibold text-cybertext">{value}</dd>
            </div>
          ))}
        </dl>
      )}
      <table className="block w-full text-left text-sm sm:table">
        <caption className="sr-only">Alert and fix times for each account</caption>
        <Head columns={["Account", "Time to alert", "Time to fix", "Confirmed fixed", "Within 14 days"]} />
        <tbody className="block sm:table-row-group">
          {clients.map((c) => {
            const m = c.metrics;
            const why = c.state === "plan" ? ON_PRO : c.state === "unread" ? COULDNT_CHECK : m && m.total === 0 ? "Nothing affected" : null;
            const values = why || !m ? Array<string>(4).fill(why ?? COULDNT_CHECK) : [alertText(m), fixText(m), `${m.fixed} of ${m.total}`, `${m.within14} of ${m.total}`];
            return (
              <tr key={c.ownerId} className={ROW}>
                <td className={cn(cell, "font-medium wrap-anywhere")} data-label="Account">
                  {c.label}
                </td>
                {["Time to alert", "Time to fix", "Confirmed fixed", "Within 14 days"].map((label, i) => (
                  <td key={label} className={cn(cell, why && "text-cybermuted")} data-label={label}>
                    {values[i]}
                  </td>
                ))}
              </tr>
            );
          })}
        </tbody>
      </table>
      <p className="text-xs text-cybermuted">These are measured times, not a promise about the next threat. &quot;Fixed&quot; means a check confirmed it. Cyber Essentials counts its 14 days from the vendor&apos;s release, which may be earlier than the day we found it.</p>
    </Card>
  );
}

function ExportButton({ token, format = "csv" }: { token: string; format?: "csv" | "pdf" }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function download() {
    setBusy(true);
    setError(null);
    try {
      const res = await fetch(`${API}?format=${format}`, { headers: { Authorization: `Bearer ${token}` } });
      if (!res.ok) throw new Error(((await res.json().catch(() => ({}))) as { error?: string }).error ?? "We couldn't make the file. Try again.");
      const url = URL.createObjectURL(await res.blob());
      const a = document.createElement("a");
      a.href = url;
      const day = new Date().toISOString().slice(0, 10);
      a.download = format === "pdf" ? `internal-threat-watch-all-clients-${day}.pdf` : `threat-watch-clients-${day}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="flex flex-wrap items-center gap-3">
      <Button variant="secondary" size="sm" onClick={download} disabled={busy}>
        <Download aria-hidden="true" />
        {busy ? "Preparing…" : format === "pdf" ? "Download internal PDF" : "Download CSV"}
      </Button>
      {error && (
        <p role="alert" className="text-sm text-danger">
          {error}
        </p>
      )}
    </div>
  );
}

/** Totals over the clients we could read, and how many we couldn't. */
function Tiles({ clients }: { clients: PortfolioClient[] }) {
  const listed = clients.filter((c) => c.access !== "none");
  // An account nobody has checked yet has no numbers to add up either.
  const read = listed.filter((c) => (c.totals?.checked ?? 0) > 0);
  const dated = read.filter((c) => c.overdue === "ok");
  const none = listed.some((c) => c.totals === null) ? COULDNT_CHECK : NOT_CHECKED_YET;
  const missing = (n: number, why: string) => (n > 0 ? `Not counting ${n} ${n === 1 ? "account" : "accounts"} ${why}` : undefined);
  const exposed = read.filter((c) => c.totals!.exposed > 0).length;
  const overdue = dated.reduce((n, c) => n + (c.totals!.overdue ?? 0), 0);
  const unreadable = listed.filter((c) => c.totals === null || c.totals.couldntCheck + c.totals.checkFailed > 0).length;
  return (
    <div className="grid gap-4 sm:grid-cols-3">
      <StatCard label="Accounts exposed" value={read.length === 0 ? none : exposed} suffix={read.length === 0 ? undefined : `of ${read.length}`} tone={exposed > 0 ? "danger" : "default"} hint={missing(listed.length - read.length, "we couldn't read or haven't checked yet")} />
      <StatCard label="Overdue fixes" value={dated.length === 0 ? (read.length === 0 ? none : read.some((c) => c.overdue === "unread") ? COULDNT_CHECK : ON_PRO) : overdue} tone={overdue > 0 ? "danger" : "default"} hint={missing(listed.length - dated.length, "below Pro, or that we couldn't read or haven't checked yet")} />
      <StatCard label="Accounts with a failed check" value={unreadable} hint="At least one asset we couldn't check, or the whole account" />
    </div>
  );
}

export function PortfolioView({ token }: { token: string }) {
  const { load, retry } = useGet<{ portfolio: Portfolio }>(API, token);
  if (load.state === "loading") {
    return (
      <div className="space-y-4" aria-busy="true" aria-label="Loading your clients">
        <Skeleton className="h-28 w-full" />
        <Skeleton className="h-64 w-full" />
      </div>
    );
  }
  if (load.state === "paused") return <Alert title="The threat board is paused">{load.message}</Alert>;
  if (load.state === "error") {
    return (
      <Alert variant="danger" title="We couldn't load your clients">
        <p>{load.message} Nothing about their systems has changed.</p>
        <Button variant="secondary" size="sm" className="mt-3" onClick={retry}>
          Try again
        </Button>
      </Alert>
    );
  }
  const { clientsRead, clients, threats } = load.data.portfolio;
  return (
    <div className="space-y-6">
      {!clientsRead && (
        <Alert variant="warning" title="Your clients are missing from this page">
          <p>We couldn&apos;t read the list of accounts you can see, so only your own is shown. That doesn&apos;t mean your clients are clear.</p>
          <Button variant="secondary" size="sm" className="mt-3" onClick={retry}>
            Try again
          </Button>
        </Alert>
      )}
      {clientsRead && clients.length === 1 && (
        <Alert title="You can't see any clients yet">
          <p>Ask each client to invite you to their team, on their Account page. They appear here once you&apos;ve joined, and you can read their threats whatever role they give you.</p>
        </Alert>
      )}
      {threats.length === 0 ? (
        <EmptyState icon={<ShieldAlert />} title="No major threats on the board" description="No major threats are on the board right now. We publish one when a serious flaw affects the kind of software small businesses run." />
      ) : (
        <>
          <Tiles clients={clients} />
          {clientsRead && (
            <div className="flex flex-wrap gap-3">
              <ExportButton token={token} />
              <ExportButton token={token} format="pdf" />
            </div>
          )}
          <ClientsTable clients={clients} />
          <Card className="space-y-1">
            <CardTitle>Threat by threat</CardTitle>
            <ul aria-label="Major threats, the ones exposing most accounts first">
              {threats.map((t) => (
                <ThreatRow key={t.slug} threat={t} clients={clients} />
              ))}
            </ul>
          </Card>
        </>
      )}
      <Metrics token={token} />
      <PortfolioSchedules token={token} />
    </div>
  );
}
