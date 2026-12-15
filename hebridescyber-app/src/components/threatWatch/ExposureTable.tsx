"use client";

// "Am I affected?" (docs/THREAT-WATCH.md §3.2, §13, E-80 phase 2): one row
// per asset with the verdict (an icon and words, never colour alone), the
// confidence and the reason in plain words, and an evidence expander. Rows
// stack into cards below the sm breakpoint (the mobile table pattern in
// ARCHITECTURE-NOTES.md). Never "safe": every Not seen row says it isn't proof.

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { ChevronDown, CircleHelp, EyeOff, OctagonAlert, TriangleAlert } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Card, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import type { ExposureView, YourStatus } from "@/lib/threatWatch/exposures";
import { ASSET_KIND_LABELS, type AssetKind, type Verdict } from "@/lib/threatWatch/reasons";
import { cn } from "@/lib/utils";
import { FixTracker } from "./FixTracker";

const VERDICT_STYLE: Record<Verdict, { icon: typeof OctagonAlert; className: string }> = {
  exposed: { icon: OctagonAlert, className: "border-danger/40 bg-danger/10 text-danger" },
  possibly_exposed: { icon: TriangleAlert, className: "border-warning/40 bg-warning/10 text-warning" },
  not_seen: { icon: EyeOff, className: "border-cyberborder bg-cyberbg text-cybertext" },
  error: { icon: CircleHelp, className: "border-cyberborder bg-cyberbg text-cybermuted" },
};

const VERDICT_ORDER: Record<Verdict, number> = { exposed: 0, possibly_exposed: 1, error: 2, not_seen: 3 };

export function VerdictBadge({ verdict, label }: { verdict: Verdict; label: string }) {
  const s = VERDICT_STYLE[verdict];
  const Icon = s.icon;
  return (
    <span className={cn("inline-flex items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 py-0.5 text-xs font-semibold", s.className)}>
      <Icon className="size-3.5" aria-hidden="true" />
      {label}
    </span>
  );
}

/** "3 hours ago", "2 days ago", "just now". */
export function timeAgo(iso: string, now: number = Date.now()): string {
  const ms = now - Date.parse(iso);
  if (Number.isNaN(ms)) return "";
  const mins = Math.floor(ms / 60000);
  if (mins < 2) return "just now";
  if (mins < 60) return `${mins} minutes ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 48) return `${hours} hour${hours === 1 ? "" : "s"} ago`;
  return `${Math.floor(hours / 24)} days ago`;
}

const dateFormat = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
const shortDate = (iso: string | null) => (iso && !Number.isNaN(Date.parse(iso)) ? dateFormat.format(new Date(iso)) : "unknown");

const OBSERVED_LABELS: Record<string, string> = {
  product: "Product",
  version: "Version",
  packagedBy: "Packaged by",
  port: "Port",
  protocol: "Protocol",
  kb: "Update",
  feature: "CPU feature",
  condition: "Condition",
  vendor: "Vendor",
  note: "Note",
};
const SOURCE_LABELS: Record<string, string> = { web_scan: "Website scan", service_scan: "Service scan", kit_watch: "Kit Watch", device_agent: "Device agent" };

function Evidence({ row }: { row: ExposureView }) {
  const observed = Object.entries(row.evidence.observed ?? {}).filter(([, v]) => v !== null && v !== "" && !(Array.isArray(v) && v.length === 0));
  return (
    <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-xs">
      <dt className="text-cybermuted">Source</dt>
      <dd className="text-cybertext">{SOURCE_LABELS[row.evidence.source] ?? row.evidence.source}</dd>
      {observed.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-cybermuted">{OBSERVED_LABELS[k] ?? k}</dt>
          <dd className="break-words font-mono text-cybertext">{Array.isArray(v) ? v.join(", ") : String(v)}</dd>
        </div>
      ))}
      {row.evidence.ruleId && (
        <>
          <dt className="text-cybermuted">Matched rule</dt>
          <dd className="font-mono text-cybertext">{row.evidence.ruleId}</dd>
        </>
      )}
      <dt className="text-cybermuted">Threat version</dt>
      <dd className="text-cybertext">{row.evidence.catalogueVersion}</dd>
      <dt className="text-cybermuted">Evidence from</dt>
      <dd className="text-cybertext">{shortDate(row.evidence.observedAt)}</dd>
    </dl>
  );
}

function ExposureRow({ row, now, token, slug }: { row: ExposureView; now: number; token: string; slug: string }) {
  const [open, setOpen] = useState(false);
  const [fixing, setFixing] = useState(false);
  // The tracker below changes the status; show its answer here at once.
  const [statusLabel, setStatusLabel] = useState(row.statusLabel);
  const trackerId = `fix-${row.id}`;
  const panelId = `evidence-${row.id}`;
  const cell = "block px-3 py-2 align-top sm:table-cell before:mb-0.5 before:block before:font-mono before:text-[11px] before:uppercase before:tracking-wide before:text-cybermuted before:content-[attr(data-label)] sm:before:hidden";
  return (
    <>
      <tr className="block border-b border-cyberborder py-2 sm:table-row sm:py-0">
        <td className={cell} data-label="Asset">
          <span className="block font-medium text-cybertext">{row.asset.label}</span>
          <span className="text-xs text-cybermuted">{row.asset.kindLabel}</span>
        </td>
        <td className={cell} data-label="Verdict">
          <VerdictBadge verdict={row.verdict} label={row.verdictLabel} />
          {statusLabel && <span className="mt-1 block text-xs text-cybermuted">Fix: {statusLabel}</span>}
        </td>
        <td className={cn(cell, "max-w-md")} data-label="Why">
          <p className="text-sm text-cybertext">{row.reasonText}</p>
          {row.caveat && row.reason !== "not_seen" && row.reason !== "not_applicable" && <p className="mt-1 text-xs text-cybermuted">{row.caveat}</p>}
          {row.checkError && (
            <p className="mt-1 text-xs text-warning">
              {row.checkError.text} ({timeAgo(row.checkError.at, now)})
            </p>
          )}
          <p className="mt-1 text-xs text-cybermuted">
            Confidence: {row.confidenceLabel}. {row.confidenceText}
          </p>
        </td>
        <td className={cell} data-label="Checked">
          <span className="block text-sm text-cybertext">{timeAgo(row.lastCheckedAt, now)}</span>
          <span className="text-xs text-cybermuted">First seen {shortDate(row.firstSeenAt)}</span>
        </td>
        <td className={cell}>
          <button
            type="button"
            aria-expanded={open}
            aria-controls={panelId}
            aria-label={`Evidence for ${row.asset.label}`}
            onClick={() => setOpen((o) => !o)}
            className="inline-flex min-h-6 items-center gap-1 rounded-sm text-sm font-medium text-neon hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-neon"
          >
            Evidence
            <ChevronDown className={cn("size-4 transition-transform", open && "rotate-180")} aria-hidden="true" />
          </button>
          {row.status && (
            <button
              type="button"
              aria-expanded={fixing}
              aria-controls={trackerId}
              aria-label={`Fix tracker for ${row.asset.label}`}
              onClick={() => setFixing((f) => !f)}
              className="ml-4 inline-flex min-h-6 items-center gap-1 whitespace-nowrap rounded-sm text-sm font-medium text-neon hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-neon sm:ml-0"
            >
              Fix tracker
              <ChevronDown className={cn("size-4 transition-transform", fixing && "rotate-180")} aria-hidden="true" />
            </button>
          )}
        </td>
      </tr>
      {open && (
        <tr id={panelId} className="block border-b border-cyberborder bg-cyberbg/50 sm:table-row">
          <td colSpan={5} className="block px-3 py-3 sm:table-cell">
            <Evidence row={row} />
          </td>
        </tr>
      )}
      {fixing && (
        <tr id={trackerId} className="block border-b border-cyberborder bg-cyberbg/50 sm:table-row">
          <td colSpan={5} className="block px-3 py-4 sm:table-cell">
            <FixTracker token={token} slug={slug} exposureId={row.id} assetLabel={row.asset.label} onStatus={setStatusLabel} />
          </td>
        </tr>
      )}
    </>
  );
}

type PageState =
  | { state: "loading" }
  | { state: "ready"; rows: ExposureView[]; nextCursor: string | null; loadingMore: boolean }
  | { state: "plan_required"; message: string }
  | { state: "error"; message: string };

/** The status line under the heading, from the board's counts. */
export function statusSentence(s: YourStatus | null | undefined, checks?: AssetKind[]): string {
  if (checks && checks.length === 0) return "We can't check for this threat automatically yet. Follow the fix steps below.";
  if (!s) return "We haven't checked your systems against this threat yet. The check runs every few hours.";
  const parts = [
    s.exposed > 0 && `${s.exposed} exposed`,
    s.possibly > 0 && `${s.possibly} possibly exposed`,
    s.error > 0 && `${s.error} we couldn't check`,
    s.notSeen > 0 && `${s.notSeen} not seen`,
  ].filter(Boolean);
  const fixed = s.fixed > 0 ? ` ${s.fixed} confirmed fixed.` : "";
  return parts.length === 0 ? "Nothing we can check is in scope for this threat yet." : `Across your systems: ${parts.join(", ")}.${fixed}`;
}

/** "Websites, services and office kit". */
export const checksPhrase = (checks: AssetKind[]) => {
  const words = checks.map((k) => `${ASSET_KIND_LABELS[k].toLowerCase()}s`.replace("office kits", "office kit"));
  return words.length <= 1 ? (words[0] ?? "") : `${words.slice(0, -1).join(", ")} and ${words[words.length - 1]}`;
};

export function AmIAffected({ token, slug, status, checks, account }: { token: string; slug: string; status: YourStatus | null | undefined; checks: AssetKind[]; account?: string }) {
  const [page, setPage] = useState<PageState>({ state: "loading" });
  const [attempt, setAttempt] = useState(0);
  const [now] = useState(() => Date.now());

  const fetchPage = useCallback(
    async (cursor: string | null): Promise<PageState> => {
      try {
        const qs = new URLSearchParams({ ...(account ? { account } : {}), ...(cursor ? { cursor } : {}) }).toString();
        const res = await fetch(`/api/threats/${encodeURIComponent(slug)}/exposures${qs ? `?${qs}` : ""}`, { headers: { Authorization: `Bearer ${token}` } });
        const body = (await res.json().catch(() => ({}))) as { exposures?: ExposureView[]; nextCursor?: string | null; error?: string; code?: string };
        if (res.ok) return { state: "ready", rows: body.exposures ?? [], nextCursor: body.nextCursor ?? null, loadingMore: false };
        if (res.status === 403 && body.code === "plan_required") return { state: "plan_required", message: body.error ?? "Per-host answers are on Pro and above." };
        return { state: "error", message: body.error ?? "Something went wrong." };
      } catch {
        return { state: "error", message: "We couldn't reach the server." };
      }
    },
    [slug, token, account]
  );

  useEffect(() => {
    let cancelled = false;
    fetchPage(null).then((p) => {
      if (!cancelled) setPage(p);
    });
    return () => {
      cancelled = true;
    };
  }, [fetchPage, attempt]);

  const loadMore = async () => {
    if (page.state !== "ready" || !page.nextCursor) return;
    const current = page;
    setPage({ ...current, loadingMore: true });
    const next = await fetchPage(current.nextCursor);
    if (next.state === "ready") setPage({ state: "ready", rows: [...current.rows, ...next.rows], nextCursor: next.nextCursor, loadingMore: false });
    else setPage({ ...current, loadingMore: false });
  };

  return (
    <Card className="space-y-4" aria-labelledby="am-i-affected">
      <CardTitle id="am-i-affected">Am I affected?</CardTitle>
      <p className="text-sm text-cybertext" aria-live="polite">
        {statusSentence(status, checks)}
      </p>
      {checks.length > 0 && <p className="text-xs text-cybermuted">For this threat we check your {checksPhrase(checks)}.</p>}
      {page.state === "loading" && (
        <div className="space-y-2" aria-busy="true" aria-label="Loading your assets">
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-10 w-full" />
        </div>
      )}
      {page.state === "plan_required" && (
        <Alert title="Per-host answers are on Pro">
          <p>
            {page.message} The board and your counts stay on every paid plan. <Link href="/pricing" className="text-neon hover:underline">Compare plans</Link>
          </p>
        </Alert>
      )}
      {page.state === "error" && (
        <Alert variant="danger" title="We couldn't load your assets">
          <p>{page.message} Nothing about your systems has changed.</p>
          <Button variant="secondary" size="sm" className="mt-3" onClick={() => { setPage({ state: "loading" }); setAttempt((a) => a + 1); }}>
            Try again
          </Button>
        </Alert>
      )}
      {page.state === "ready" && page.rows.length === 0 && checks.length > 0 && (
        <p className="text-sm text-cybermuted">We have nothing to check yet. Add a site, list your office kit, or install the device agent.</p>
      )}
      {page.state === "ready" && page.rows.length > 0 && (
        <>
          <table className="block w-full text-left sm:table">
            <caption className="sr-only">Each of your assets and whether this threat affects it</caption>
            <thead className="hidden border-b border-cyberborder font-mono text-xs uppercase tracking-wide text-cybermuted sm:table-header-group">
              <tr>
                <th scope="col" className="px-3 py-2 font-normal">Asset</th>
                <th scope="col" className="px-3 py-2 font-normal">Verdict</th>
                <th scope="col" className="px-3 py-2 font-normal">Why</th>
                <th scope="col" className="px-3 py-2 font-normal">Checked</th>
                <th scope="col" className="px-3 py-2 font-normal"><span className="sr-only">Evidence and fix tracker</span></th>
              </tr>
            </thead>
            <tbody className="block sm:table-row-group">
              {[...page.rows]
                .sort((a, b) => VERDICT_ORDER[a.verdict] - VERDICT_ORDER[b.verdict])
                .map((row) => (
                  <ExposureRow key={row.id} row={row} now={now} token={token} slug={slug} />
                ))}
            </tbody>
          </table>
          {page.nextCursor && (
            <Button variant="secondary" size="sm" onClick={loadMore} disabled={page.loadingMore}>
              {page.loadingMore ? "Loading…" : "Show more"}
            </Button>
          )}
        </>
      )}
    </Card>
  );
}
