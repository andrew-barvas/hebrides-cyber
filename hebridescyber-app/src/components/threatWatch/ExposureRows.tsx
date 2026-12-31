"use client";

// The exposures page's table (docs/THREAT-WATCH.md §3.8, §13): the columns
// someone chose, a tick box per row, and a details row with why it ranks
// where it does, the asset's own details and the fix tracker. Rows stack into
// cards on a phone (the mobile table pattern in ARCHITECTURE-NOTES.md).

import Link from "next/link";
import { useCallback, useEffect, useId, useRef, useState } from "react";
import { ChevronDown } from "lucide-react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { CRITICALITIES, ENVIRONMENTS } from "@/lib/targetCriticality";
import type { ListedExposure } from "@/lib/threatWatch/exposureList";
import { COLUMN_LABELS, CRITICALITY_LABELS, ENVIRONMENT_LABELS, filtersToParams, type ExposureColumn, type ExposureFilterSet, type ExposureSort } from "@/lib/threatWatch/filters";
import { cn } from "@/lib/utils";
import { callApi, SELECT_CLASS, withAccount, type Options } from "./api";
import { timeAgo } from "./timeAgo";
import { WhyWeSayThis } from "./WhyWeSayThis";
import { VerdictBadge } from "./badges";
import { FixTracker } from "./FixTracker";

const dateFormat = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
export const shortDate = (iso: string | null) => (iso && !Number.isNaN(Date.parse(iso)) ? dateFormat.format(new Date(iso)) : "unknown");

const CELL =
  "block py-1.5 align-top text-sm text-cybertext wrap-anywhere sm:table-cell sm:px-3 sm:py-2 before:mb-0.5 before:block before:font-mono before:text-[11px] before:uppercase before:tracking-wide before:text-cybermuted before:content-[attr(data-label)] sm:before:hidden";
const LINK_BUTTON = "inline-flex min-h-6 items-center gap-1 whitespace-nowrap rounded-sm text-sm max-md:min-h-11 font-medium text-neon hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-neon";

export type Selection = ReadonlyMap<string, ListedExposure>;

/** Everything a row needs to act, the same for every row on the page. */
export type RowContext = {
  token: string;
  account?: string;
  options: Options | null;
  columns: ExposureColumn[];
  selection: Selection;
  onSelect: (rows: ListedExposure[], on: boolean) => void;
  /** Something about the row changed: read the list again. */
  onChanged: () => void;
};

function Cell({ column, row, personName }: { column: ExposureColumn; row: ListedExposure; personName: (id: string) => string }) {
  switch (column) {
    case "threat":
      return <span className="font-medium">{row.threat.name}</span>;
    case "verdict":
      return (
        <>
          <VerdictBadge verdict={row.verdict} label={row.verdictLabel} />
          {row.checkError && <span className="mt-1 block text-xs text-warning">The last check failed</span>}
          <span className="mt-1 block text-xs text-cybermuted">Worked out {timeAgo(row.lastCheckedAt)}</span>
        </>
      );
    case "confidence":
      return row.verdict === "error" ? "Not known" : row.confidenceLabel;
    case "status":
      return (
        <>
          {row.workStatusLabel ?? "Nothing to fix"}
          {row.awaitingApproval && <span className="block text-xs text-cybermuted">Risk acceptance waiting for approval</span>}
          {row.status === "no_longer_seen" && <span className="block text-xs text-cybermuted">No longer seen, not confirmed fixed</span>}
          {row.mitigated && row.workStatus !== "mitigated" && row.workStatus !== "resolved" && <span className="block text-xs text-cybermuted">Mitigation in place</span>}
        </>
      );
    case "priority":
      return (
        <>
          <span className="font-mono font-semibold">{row.priority.score}</span>
          {row.priority.reason && <span className="block text-xs text-cybermuted">{row.priority.reason}</span>}
        </>
      );
    case "owner":
      return row.assignee ? <span className="break-all">{personName(row.assignee)}</span> : <span className="text-cybermuted">Unassigned</span>;
    case "deadline":
      return row.dueAt ? <span className={cn(row.overdue && "font-medium text-danger")}>{`${row.overdue ? "Overdue: was due" : "Due"} ${shortDate(row.dueAt)}`}</span> : <span className="text-cybermuted">None</span>;
    case "asset_kind":
      return row.asset.kindLabel;
    case "tags":
      return row.context.tags.length > 0 ? row.context.tags.map((t) => t.name).join(", ") : <span className="text-cybermuted">None</span>;
    case "criticality":
      return CRITICALITY_LABELS[row.context.criticality];
    case "environment":
      return ENVIRONMENT_LABELS[row.context.environment ?? "none"];
    case "first_seen":
      return shortDate(row.firstSeenAt);
  }
}

/** Criticality, environment and tags: the asset's, wherever it appears. */
function AssetDetails({ row, ctx }: { row: ListedExposure; ctx: RowContext }) {
  const ids = useId();
  const { options, token, account } = ctx;
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const deviceLocked = row.asset.kind === "device" && !options?.rights.devices;
  const canContext = Boolean(options?.rights.context) && !deviceLocked;
  const canTag = Boolean(options?.rights.tag) && !deviceLocked;
  const mine = new Set(row.context.tags.map((t) => t.id));
  const spare = (options?.tags ?? []).filter((t) => !mine.has(t.id));

  const send = async (path: string, method: "PATCH" | "POST", body: unknown) => {
    setBusy(true);
    setProblem(null);
    const r = await callApi<{ results?: Array<{ ok: boolean; error?: string }> }>(token, withAccount(path, account), method, body);
    const refused = r.ok ? r.body.results?.find((x) => !x.ok)?.error : r.error;
    if (refused) setProblem(refused);
    else ctx.onChanged();
    setBusy(false);
  };
  const tag = (action: "tag_add" | "tag_remove", id: string) => send("/api/threats/exposures/bulk", "POST", { action, ids: [row.id], tag: id });

  return (
    <section aria-label={`Details of ${row.asset.label}`} className="space-y-3">
      <h3 className="text-sm font-semibold text-cybertext">About this asset</h3>
      {row.asset.kind === "service" && <p className="text-xs text-cybermuted">A service shares its website&apos;s details, so a change here is a change to both.</p>}
      {deviceLocked && <p className="text-xs text-cybermuted">Only the account owner can change a device&apos;s details.</p>}
      <div className="grid gap-3 sm:grid-cols-3">
        <div>
          <Label htmlFor={`${ids}-crit`}>Criticality</Label>
          <select id={`${ids}-crit`} className={`mt-1 ${SELECT_CLASS}`} disabled={busy || !canContext} value={row.context.criticality} onChange={(e) => void send(`/api/threats/assets/${row.assetId}`, "PATCH", { criticality: e.target.value })}>
            {CRITICALITIES.map((c) => (
              <option key={c} value={c}>
                {CRITICALITY_LABELS[c]}
              </option>
            ))}
          </select>
        </div>
        <div>
          <Label htmlFor={`${ids}-env`}>Environment</Label>
          <select id={`${ids}-env`} className={`mt-1 ${SELECT_CLASS}`} disabled={busy || !canContext} value={row.context.environment ?? ""} onChange={(e) => void send(`/api/threats/assets/${row.assetId}`, "PATCH", { environment: e.target.value || null })}>
            <option value="">{ENVIRONMENT_LABELS.none}</option>
            {ENVIRONMENTS.map((v) => (
              <option key={v} value={v}>
                {ENVIRONMENT_LABELS[v]}
              </option>
            ))}
          </select>
        </div>
        {canTag && spare.length > 0 && (
          <div>
            <Label htmlFor={`${ids}-tag`}>Add a tag</Label>
            <select id={`${ids}-tag`} className={`mt-1 ${SELECT_CLASS}`} disabled={busy} value="" onChange={(e) => e.target.value && void tag("tag_add", e.target.value)}>
              <option value="">Choose a tag</option>
              {spare.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>
      {row.context.tags.length > 0 && (
        <ul aria-label={`Tags on ${row.asset.label}`} className="flex flex-wrap gap-2">
          {row.context.tags.map((t) => (
            <li key={t.id} className="inline-flex items-center gap-1 rounded-full border border-cyberborder px-2.5 py-0.5 text-xs text-cybertext">
              {t.name}
              {canTag && (
                <button type="button" disabled={busy} aria-label={`Remove the tag ${t.name} from ${row.asset.label}`} onClick={() => void tag("tag_remove", t.id)} className="min-h-6 min-w-6 rounded-full max-md:min-h-11 max-md:min-w-11 hover:bg-cybertext/10 focus-visible:outline-2 focus-visible:outline-neon">
                  ×
                </button>
              )}
            </li>
          ))}
        </ul>
      )}
      {problem && (
        <p role="alert" className="text-sm text-danger">
          {problem}
        </p>
      )}
    </section>
  );
}

function Row({ row, ctx }: { row: ListedExposure; ctx: RowContext }) {
  const [open, setOpen] = useState(false);
  const panelId = `exposure-${row.id}`;
  const name = `${row.threat.name} on ${row.asset.label}`;
  const personName = (id: string) => {
    if (ctx.options?.people === null) return "Someone on the team";
    return ctx.options?.people.find((p) => p.id === id)?.email ?? "Someone no longer on the team";
  };
  return (
    <>
      <tr className="flex flex-col border-b border-cyberborder py-3 sm:table-row sm:py-0">
        <td className="block align-top sm:table-cell sm:px-3 sm:pt-2">
          <label className="inline-flex min-h-6 items-center gap-2 max-md:min-h-11 text-xs text-cybermuted">
            <input type="checkbox" aria-label={`Select ${name}`} checked={ctx.selection.has(row.id)} onChange={(e) => ctx.onSelect([row], e.target.checked)} className="size-5 accent-neon" />
            <span aria-hidden="true" className="sm:hidden">
              Select
            </span>
          </label>
        </td>
        <td className={CELL} data-label="Asset">
          <span className="block font-medium">{row.asset.label}</span>
          {!ctx.columns.includes("asset_kind") && <span className="text-xs text-cybermuted">{row.asset.kindLabel}</span>}
        </td>
        {ctx.columns.map((c) => (
          <td key={c} className={CELL} data-label={COLUMN_LABELS[c]}>
            <Cell column={c} row={row} personName={personName} />
          </td>
        ))}
        <td className="block py-1.5 align-top sm:table-cell sm:px-3 sm:py-2">
          <button type="button" aria-expanded={open} aria-controls={panelId} aria-label={`Details: ${name}`} onClick={() => setOpen((o) => !o)} className={LINK_BUTTON}>
            Details
            <ChevronDown className={cn("size-4 transition-transform", open && "rotate-180")} aria-hidden="true" />
          </button>
        </td>
      </tr>
      {open && (
        <tr id={panelId} className="block border-b border-cyberborder bg-cyberbg/50 sm:table-row">
          <td colSpan={ctx.columns.length + 3} className="block space-y-5 py-4 sm:table-cell sm:px-3">
            <h2 className="sr-only">Details of {name}</h2>
            <div className="space-y-1 text-sm">
              <p className="text-cybertext">{row.reasonText}</p>
              {row.nextStep && <p className="text-cybertext"><span className="font-medium">Next step:</span> {row.nextStep}</p>}
              {row.caveat && row.reason !== "not_seen" && row.reason !== "not_applicable" && <p className="text-xs text-cybermuted">{row.caveat}</p>}
              {row.checkError && <p className="text-xs text-warning">{row.checkError.text}</p>}
              <p className="text-xs text-cybermuted">
                Confidence: {row.confidenceLabel}. {row.confidenceText}
              </p>
              <Link href={withAccount(`/dashboard/threats/${row.threat.slug}`, ctx.account)} className={LINK_BUTTON}>
                About {row.threat.name} and how to fix it
              </Link>
            </div>
            <WhyWeSayThis row={row} />
            <AssetDetails row={row} ctx={ctx} />
            {row.status && <FixTracker token={ctx.token} slug={row.threat.slug} exposureId={row.id} assetLabel={row.asset.label} onStatus={(label) => label !== row.statusLabel && ctx.onChanged()} onChanged={ctx.onChanged} />}
          </td>
        </tr>
      )}
    </>
  );
}

type Page = { exposures: ListedExposure[]; nextCursor: string | null; total?: number | null };
type Load = { state: "loading" } | { state: "ready"; rows: ListedExposure[]; nextCursor: string | null; more: "idle" | "loading" | string } | { state: "error"; message: string };

/**
 * One list: the whole page's, or one group's. It reads its own pages.
 * A new `reloadKey` reads the same rows again and keeps what's on screen until
 * the answer is in, so an open row doesn't close under someone's hands.
 */
export function ExposureRows({ filters, sort, ctx, reloadKey, label, onTotal }: { filters: ExposureFilterSet; sort: ExposureSort; ctx: RowContext; reloadKey: number; label: string; onTotal?: (total: number | null) => void }) {
  const [load, setLoad] = useState<Load>({ state: "loading" });
  const [attempt, setAttempt] = useState(0);
  const { token, account } = ctx;
  const query = filtersToParams(filters).toString();

  // How many rows are on screen, so reading again brings back as many.
  const shown = useRef(0);
  useEffect(() => {
    shown.current = load.state === "ready" ? load.rows.length : 0;
  }, [load]);

  const read = useCallback(
    (cursor: string | null) => {
      const params = new URLSearchParams(query);
      params.set("sort", sort);
      if (cursor) params.set("cursor", cursor);
      return callApi<Page>(token, withAccount("/api/threats/exposures", account, params));
    },
    [query, sort, token, account]
  );

  useEffect(() => {
    let cancelled = false;
    (async () => {
      const want = shown.current;
      const first = await read(null);
      let last = first;
      const rows = first.ok ? [...first.body.exposures] : [];
      while (!cancelled && last.ok && last.body.nextCursor && rows.length < want) {
        last = await read(last.body.nextCursor);
        if (last.ok) rows.push(...last.body.exposures);
      }
      if (cancelled) return;
      setLoad(last.ok ? { state: "ready", rows, nextCursor: last.body.nextCursor, more: "idle" } : { state: "error", message: last.error });
      onTotal?.(first.ok ? (first.body.total ?? null) : null);
    })();
    return () => {
      cancelled = true;
    };
  }, [read, reloadKey, attempt, onTotal]);

  if (load.state === "loading") {
    return (
      <div className="space-y-2" aria-busy="true" aria-label={`Loading ${label}`}>
        <Skeleton className="h-12 w-full" />
        <Skeleton className="h-12 w-full" />
        <Skeleton className="h-12 w-full" />
      </div>
    );
  }
  if (load.state === "error") {
    return (
      <Alert variant="danger" title="We couldn't load this list">
        <p>{load.message} Nothing about your systems has changed.</p>
        <Button variant="secondary" size="sm" className="mt-3" onClick={() => { setLoad({ state: "loading" }); setAttempt((a) => a + 1); }}>
          Try again
        </Button>
      </Alert>
    );
  }
  if (load.rows.length === 0) return <p className="text-sm text-cybermuted">Nothing matches. That only covers what our scans and agents can see.</p>;

  const all = load.rows.every((r) => ctx.selection.has(r.id));
  const more = async () => {
    if (!load.nextCursor) return;
    setLoad({ ...load, more: "loading" });
    const r = await read(load.nextCursor);
    // Anything already here is left out, in case a row moved between pages.
    const have = new Set(load.rows.map((x) => x.id));
    setLoad(r.ok ? { state: "ready", rows: [...load.rows, ...r.body.exposures.filter((x) => !have.has(x.id))], nextCursor: r.body.nextCursor, more: "idle" } : { ...load, more: r.error });
  };
  return (
    <div className="space-y-3">
      <label className="inline-flex min-h-6 items-center gap-2 max-md:min-h-11 text-sm text-cybertext">
        <input type="checkbox" checked={all} onChange={(e) => ctx.onSelect(load.rows, e.target.checked)} className="size-5 accent-neon" />
        Select all {load.rows.length} shown
      </label>
      <div className="sm:overflow-x-auto">
        <table className="block w-full text-left sm:table">
          <caption className="sr-only">{label}</caption>
          <thead className="hidden border-b border-cyberborder font-mono text-xs uppercase tracking-wide text-cybermuted sm:table-header-group">
            <tr>
              <th scope="col" className="px-3 py-2 font-normal">
                <span className="sr-only">Select</span>
              </th>
              <th scope="col" className="px-3 py-2 font-normal">
                Asset
              </th>
              {ctx.columns.map((c) => (
                <th key={c} scope="col" className="px-3 py-2 font-normal">
                  {COLUMN_LABELS[c]}
                </th>
              ))}
              <th scope="col" className="px-3 py-2 font-normal">
                <span className="sr-only">Details</span>
              </th>
            </tr>
          </thead>
          <tbody className="block sm:table-row-group">
            {load.rows.map((r) => (
              <Row key={r.id} row={r} ctx={ctx} />
            ))}
          </tbody>
        </table>
      </div>
      {load.nextCursor && (
        <Button variant="secondary" size="sm" onClick={() => void more()} disabled={load.more === "loading"}>
          {load.more === "loading" ? "Loading…" : "Show more"}
        </Button>
      )}
      {load.more !== "idle" && load.more !== "loading" && (
        <p role="alert" className="text-sm text-danger">
          We couldn&apos;t load the rest. {load.more}
        </p>
      )}
    </div>
  );
}
