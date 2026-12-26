"use client";

// Dashboard overview: the top of the work list (docs/WORK-LIST.md) — scan
// findings, assets Exposed to a threat and penetration-test findings, on one
// scale (estatePriority.ts), each with the plain-English reason for its place.
// It shows the same list as /dashboard/work, so the two can't disagree.
//
// Renders nothing until the data is back. A failed load says so rather than
// showing an empty list, which would read as "nothing to fix".
import { useEffect, useState } from "react";
import Link from "next/link";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { filtersToParams, UNRESOLVED_WORK_STATUSES } from "@/lib/threatWatch/filters";
import type { WorkItem, WorkPart } from "@/lib/workList";

export const FIX_FIRST_PREVIEW = 5;

type State = { kind: "loading" } | { kind: "error" } | { kind: "ready"; items: WorkItem[]; total: number; exposures: number; complete: boolean };

const EXPOSED = filtersToParams({ verdict: ["exposed"], status: UNRESOLVED_WORK_STATUSES }).toString();

const SEVERITY_CLASS: Record<WorkItem["severity"], string> = {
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
    fetch("/api/work?view=todo", { headers: { Authorization: `Bearer ${token}` } })
      .then(async (res): Promise<State> => {
        if (!res.ok) return { kind: "error" };
        const body = (await res.json()) as { items: WorkItem[]; counts: { todo: number; threat: number }; complete: boolean; couldNotCheck: WorkPart[] };
        // Without the scan findings this isn't a list of what to fix first.
        if (body.couldNotCheck.includes("scan")) return { kind: "error" };
        return { kind: "ready", items: body.items.slice(0, FIX_FIRST_PREVIEW), total: body.counts.todo, exposures: body.counts.threat, complete: body.complete };
      })
      .catch((): State => ({ kind: "error" }))
      .then((next) => {
        if (!cancelled) setState(next);
      });
    return () => {
      cancelled = true;
    };
  }, [token]);

  if (state.kind === "loading") return null;

  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle as="h2">fix this first</CardTitle>
          <CardDescription className="mt-1">
            Everything open across your sites, most urgent first. Set how critical each site is under Assets.
          </CardDescription>
        </div>
        {state.kind === "ready" && (state.total > 0 || state.exposures > 0) && (
          <div className="flex flex-wrap gap-x-4 gap-y-1">
            {state.total > 0 && (
              <Link href="/dashboard/work" className="text-sm text-neon hover:underline">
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
      ) : state.items.length === 0 && state.complete ? (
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
