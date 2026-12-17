"use client";

// Dashboard overview: the top of the estate "fix this first" list (P1-2) —
// open findings across every site, ranked by estatePriority.ts, each with the
// plain-English reason for its place. Data from GET /api/findings?sort=priority.
// Assets Exposed to a Threat Watch threat rank among them, on the same scale
// (docs/THREAT-WATCH.md §3.8), where the account has Threat Watch.
//
// Renders nothing until the data is back, and nothing before migration 043
// (no finding lifecycle). A failed load says so rather than showing an empty
// list, which would read as "nothing to fix".
import { useEffect, useState } from "react";
import Link from "next/link";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import type { Priority } from "@/lib/estatePriority";
import type { FindingRow } from "@/lib/findingsView";
import type { ListedExposure } from "@/lib/threatWatch/exposureList";
import { filtersToParams, UNRESOLVED_WORK_STATUSES } from "@/lib/threatWatch/filters";

export const FIX_FIRST_PREVIEW = 5;

type Finding = FindingRow & { priority: Priority };
/** One line of the list, whichever of the two it came from. */
type Item = { key: string; score: number; severity: FindingRow["severity"]; title: string; host: string; reason: string; href: string | null };
type State = { kind: "loading" } | { kind: "hidden" } | { kind: "error" } | { kind: "ready"; items: Item[]; total: number; exposures: number; complete: boolean };

const fromFinding = (f: Finding): Item => ({ key: f.key, score: f.priority.score, severity: f.severity, title: f.title, host: f.host, reason: f.priority.reason, href: f.scanId ? `/dashboard/scans/${f.scanId}` : null });
const fromExposure = (e: ListedExposure): Item => ({
  key: `threat-${e.id}`,
  score: e.priority.score,
  severity: e.threat.severity,
  title: e.threat.name,
  host: e.asset.label,
  reason: e.priority.reason,
  href: `/dashboard/threats/${e.threat.slug}`,
});

const EXPOSED = filtersToParams({ verdict: ["exposed"], status: UNRESOLVED_WORK_STATUSES }).toString();

/** The most urgent Exposed assets. None without Threat Watch (off, or not on this plan); null when they couldn't be read. */
async function loadExposed(token: string): Promise<{ items: Item[]; total: number } | null> {
  try {
    const res = await fetch(`/api/threats/exposures?${EXPOSED}&limit=${FIX_FIRST_PREVIEW}`, { headers: { Authorization: `Bearer ${token}` } });
    if (res.status === 404 || res.status === 403) return { items: [], total: 0 };
    if (!res.ok) return null;
    const body = (await res.json()) as { exposures?: ListedExposure[]; total?: number | null };
    const items = (body.exposures ?? []).map(fromExposure);
    return { items, total: body.total ?? items.length };
  } catch {
    return null;
  }
}

const SEVERITY_CLASS: Record<FindingRow["severity"], string> = {
  critical: "text-danger",
  high: "text-danger",
  medium: "text-warning",
  low: "text-cybermuted",
  info: "text-cybermuted",
};

export default function FixFirstPanel({ token }: { token: string | null }) {
  const [state, setState] = useState<State>({ kind: "loading" });

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    Promise.all([fetch(`/api/findings?sort=priority&view=rows&pageSize=${FIX_FIRST_PREVIEW}`, { headers: { Authorization: `Bearer ${token}` } }), loadExposed(token)])
      .then(async ([res, exposed]): Promise<State> => {
        if (!res.ok) return { kind: "error" };
        const body = (await res.json()) as { available?: boolean; items?: Finding[]; totalFindings?: number; priorityComplete?: boolean; truncated?: boolean };
        if (!body.available) return { kind: "hidden" };
        // Both lists are already in order, so the top of the two together is in these.
        const items = [...(body.items ?? []).map(fromFinding), ...(exposed?.items ?? [])].sort((a, b) => b.score - a.score).slice(0, FIX_FIRST_PREVIEW);
        return { kind: "ready", items, total: body.totalFindings ?? 0, exposures: exposed?.total ?? 0, complete: body.priorityComplete !== false && !body.truncated && exposed !== null };
      })
      .catch((): State => ({ kind: "error" }))
      .then((next) => {
        if (!cancelled) setState(next);
      });
    return () => {
      cancelled = true;
    };
  }, [token]);

  if (state.kind === "loading" || state.kind === "hidden") return null;

  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle as="h2">fix this first</CardTitle>
          <CardDescription className="mt-1">
            Open findings across all your sites, most urgent first. Set how critical each site is under Assets.
          </CardDescription>
        </div>
        {state.kind === "ready" && (state.total > 0 || state.exposures > 0) && (
          <div className="flex flex-wrap gap-x-4 gap-y-1">
            {state.total > 0 && (
              <Link href="/dashboard/findings?sort=priority" className="text-sm text-neon hover:underline">
                See all {state.total}
              </Link>
            )}
            {state.exposures > 0 && (
              <Link href={`/dashboard/threats/exposures?${EXPOSED}`} className="text-sm text-neon hover:underline">
                Exposed to threats: {state.exposures}
              </Link>
            )}
          </div>
        )}
      </CardHeader>
      {state.kind === "error" ? (
        <p role="alert" className="text-sm text-danger">
          Couldn&apos;t load your priority list. Refresh to try again.
        </p>
      ) : state.items.length === 0 ? (
        <p className="text-sm text-cybermuted">Nothing open to fix across your sites.</p>
      ) : (
        <>
          <ol className="divide-y divide-cyberborder" aria-label="Findings to fix first">
            {state.items.map((f, i) => (
              <li key={f.key} className="flex items-start gap-3 py-2">
                <span className="w-6 shrink-0 font-mono text-sm font-semibold text-neon" aria-hidden="true">
                  {i + 1}
                </span>
                <div className="min-w-0 flex-1">
                  <p className="text-sm text-cybertext">
                    <span className={`mr-1.5 font-mono text-[11px] uppercase ${SEVERITY_CLASS[f.severity]}`}>{f.severity}</span>
                    {f.href ? (
                      <Link href={f.href} className="hover:underline">
                        {f.title}
                      </Link>
                    ) : (
                      f.title
                    )}
                  </p>
                  <p className="break-all text-xs text-cybermuted">{f.host}</p>
                  <p className="text-xs text-cybertext/80">Why here: {f.reason}</p>
                </div>
              </li>
            ))}
          </ol>
          {!state.complete && (
            <p className="mt-2 text-xs text-warning">Some data couldn&apos;t be read, so this ranking may be incomplete.</p>
          )}
        </>
      )}
    </Card>
  );
}
