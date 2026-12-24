"use client";

// "What we can't see" on the threat board (docs/THREAT-WATCH.md §3.8): the
// gaps behind a Not seen. A list that couldn't be read says so, and "no gaps"
// is only said when all of them were. Below them, how old the lists we compare
// with are.

import Link from "next/link";
import { useEffect, useState } from "react";
import { EyeOff } from "lucide-react";
import { Card, CardTitle } from "@/components/ui/card";
import type { Coverage, CoverageGap } from "@/lib/threatWatch/coverage";
import type { SourceFreshness, SourceKey } from "@/lib/threatWatch/sourceFreshness";
import { cn } from "@/lib/utils";
import { callApi, withAccount } from "./api";
import { shortDate } from "./ExposureRows";
import { timeAgo } from "./timeAgo";

const COPY: Record<CoverageGap["kind"], { title: (n: number) => string; unread: string; href: string; action: string }> = {
  sites: { title: (n) => `${n} ${n === 1 ? "website" : "websites"} with no scan in 14 days`, unread: "We couldn't check when your websites were last scanned.", href: "/dashboard/scans", action: "Run a scan" },
  devices: { title: (n) => `${n} ${n === 1 ? "device" : "devices"} not heard from in 7 days`, unread: "We couldn't check when your devices last reported.", href: "/dashboard/cyber-essentials/devices", action: "See devices" },
  kit: { title: (n) => `${n} ${n === 1 ? "item" : "items"} of office kit with no version`, unread: "We couldn't check your office kit's versions.", href: "/dashboard/cyber-essentials/kit", action: "Add versions" },
  errors: { title: (n) => `${n} ${n === 1 ? "asset" : "assets"} we couldn't check`, unread: "We couldn't list the assets we failed to check.", href: "/dashboard/threats/exposures?verdict=error&sort=asset", action: "See which" },
};

const SOURCE_LABEL: Record<SourceKey, string> = {
  exploited: "Known exploited list (CISA)",
  vendors: "Vendor and NCSC advisories",
  answers: "Your answers worked out from them",
};
const age = (s: SourceFreshness) => (s.state === "unknown" ? "Couldn't check" : s.at ? timeAgo(s.at) : "Not yet");

function Sources({ sources }: { sources: SourceFreshness[] }) {
  const late = sources.some((s) => s.state === "late");
  return (
    <section aria-label="How up to date this is" className="space-y-2 border-t border-cyberborder pt-3">
      <h3 className="text-sm font-semibold text-cybertext">How up to date this is</h3>
      <dl className="space-y-1 text-sm">
        {sources.map((s) => (
          <div key={s.key} className="flex flex-wrap justify-between gap-x-3">
            <dt className="text-cybermuted">{SOURCE_LABEL[s.key]}</dt>
            <dd className={cn(s.state === "fresh" ? "text-cybertext" : "text-warning")}>{age(s)}</dd>
          </div>
        ))}
      </dl>
      {late && <p className="text-xs text-warning">Something hasn&apos;t been updated for 12 hours or more, so a very new threat may be missing. We&apos;re told when this happens.</p>}
    </section>
  );
}

export function CoveragePanel({ token, account }: { token: string; account?: string }) {
  const [state, setState] = useState<{ kind: "loading" } | { kind: "hidden" } | { kind: "error" } | { kind: "ready"; coverage: Coverage & { sources?: SourceFreshness[] } }>({ kind: "loading" });
  useEffect(() => {
    let cancelled = false;
    callApi<Coverage & { sources?: SourceFreshness[] }>(token, withAccount("/api/threats/coverage", account)).then((r) => {
      if (cancelled) return;
      // On Basic there are no per-asset answers to have gaps in.
      setState(r.ok ? { kind: "ready", coverage: r.body } : r.status === 403 ? { kind: "hidden" } : { kind: "error" });
    });
    return () => {
      cancelled = true;
    };
  }, [token, account]);
  if (state.kind === "loading" || state.kind === "hidden") return null;
  const gaps = state.kind === "ready" ? state.coverage.gaps.filter((g) => g.total !== 0) : [];
  return (
    <Card className="space-y-3">
      <div className="flex items-center gap-2">
        <EyeOff className="size-4 text-cybermuted" aria-hidden="true" />
        <CardTitle>What we can&apos;t see</CardTitle>
      </div>
      <p className="text-sm text-cybermuted">&quot;Not seen&quot; is only as good as what we can see. Closing these gaps makes the answers above more reliable.</p>
      {state.kind === "error" && <p className="text-sm text-warning">We couldn&apos;t check for gaps just now. Reload the page to try again.</p>}
      {state.kind === "ready" && gaps.length === 0 && <p className="text-sm text-cybertext">No gaps in the sites, devices and office kit on your account. We can&apos;t know about anything that isn&apos;t on it.</p>}
      {gaps.length > 0 && (
        <ul className="space-y-2">
          {gaps.map((g) => {
            const copy = COPY[g.kind];
            if (g.total === null) {
              return (
                <li key={g.kind} className="text-sm text-warning">
                  {copy.unread}
                </li>
              );
            }
            return (
              <li key={g.kind}>
                <details className="rounded-md border border-cyberborder px-3 py-2 text-sm">
                  <summary className="min-h-6 max-md:min-h-11 cursor-pointer font-medium text-cybertext">{copy.title(g.total)}</summary>
                  <ul className="mt-2 space-y-1 text-cybermuted">
                    {g.items.map((i, n) => (
                      <li key={`${i.label}-${n}`} className="wrap-anywhere">
                        {i.label}
                        {(g.kind === "sites" || g.kind === "devices") && <span className="text-xs"> · {i.lastSeenAt ? `last seen ${shortDate(i.lastSeenAt)}` : "never seen"}</span>}
                      </li>
                    ))}
                  </ul>
                  {g.total > g.items.length && <p className="mt-1 text-xs text-cybermuted">And {g.total - g.items.length} more.</p>}
                  {(g.kind === "errors" || !account) && (
                    <Link href={g.kind === "errors" && account ? `${copy.href}&account=${encodeURIComponent(account)}` : copy.href} className="mt-2 inline-flex min-h-6 items-center max-md:min-h-11 font-medium text-neon hover:underline">
                      {copy.action}
                    </Link>
                  )}
                </details>
              </li>
            );
          })}
        </ul>
      )}
      {state.kind === "ready" && state.coverage.sources && <Sources sources={state.coverage.sources} />}
    </Card>
  );
}
