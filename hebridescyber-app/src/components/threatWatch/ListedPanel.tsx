"use client";

// "New flaws in things you run" on the threat board (docs/THREAT-WATCH.md
// §3.8): entries on the automatic list that name software or kit on the
// account. It compares names and versions, so it only ever says "older than
// the fix" or "check the version", and no match is never called good news.

import Link from "next/link";
import { useEffect, useState } from "react";
import { Radar } from "lucide-react";
import { Card, CardTitle } from "@/components/ui/card";
import type { OwnedList } from "@/lib/threatWatch/ownedList";
import type { OwnedMatch, OwnedMatchAsset } from "@/lib/threatWatch/ownedMatches";
import { cn } from "@/lib/utils";
import { callApi, withAccount } from "./api";
import { timeAgo } from "./timeAgo";

const LIMITS = "This compares names and versions only, so it can miss things.";

function assetLine(a: OwnedMatchAsset): string {
  const what = `${a.label}: ${a.software}${a.version ? ` ${a.version}` : ", version not known"}.`;
  if (a.state === "check") return what;
  return `${what} ${a.fixedIn ? `The fix is in ${a.fixedIn}.` : "The maker lists this version as affected."}`;
}

function Match({ m }: { m: OwnedMatch }) {
  return (
    <li className="space-y-1 rounded-md border border-cyberborder px-3 py-2 text-sm">
      <Link href={`/threats/${m.cveId.toLowerCase()}`} className="inline-block font-medium text-cybertext underline max-md:min-h-11 max-md:py-2">
        {m.product}: {m.cveId}
      </Link>
      <p className="flex flex-wrap gap-x-3 text-xs">
        <span className={cn("font-semibold", m.state === "behind" ? "text-danger" : "text-warning")}>{m.state === "behind" ? "Older than the fix" : "Check the version"}</span>
        {m.exploited && <span className="text-cybertext">{m.ransomware ? "Used in ransomware attacks" : "Used in attacks"}</span>}
      </p>
      <ul className="space-y-0.5 text-cybermuted">
        {m.assets.map((a, i) => (
          <li key={`${a.label}-${a.software}-${i}`} className="break-words">
            {assetLine(a)}
          </li>
        ))}
      </ul>
      {m.assetTotal > m.assets.length && <p className="text-xs text-cybermuted">And {m.assetTotal - m.assets.length} more.</p>}
    </li>
  );
}

export function ListedPanel({ token, account }: { token: string; account?: string }) {
  const [state, setState] = useState<{ kind: "loading" } | { kind: "hidden" } | { kind: "error" } | { kind: "ready"; list: OwnedList }>({ kind: "loading" });
  useEffect(() => {
    let cancelled = false;
    callApi<{ list: OwnedList | null }>(token, withAccount("/api/threats/listed", account)).then((r) => {
      if (cancelled) return;
      // Basic has no per-asset answers, and the list can be switched off.
      if (r.ok) setState(r.body.list ? { kind: "ready", list: r.body.list } : { kind: "hidden" });
      else setState(r.status === 403 ? { kind: "hidden" } : { kind: "error" });
    });
    return () => {
      cancelled = true;
    };
  }, [token, account]);
  if (state.kind === "loading" || state.kind === "hidden") return null;
  const list = state.kind === "ready" ? state.list : null;
  return (
    <Card className="space-y-3">
      <div className="flex items-center gap-2">
        <Radar className="size-4 text-cybermuted" aria-hidden="true" />
        <CardTitle>New flaws in things you run</CardTitle>
      </div>
      <p className="text-sm text-cybermuted">
        We compare the{" "}
        <Link href="/threats" className="underline">
          automatic list
        </Link>{" "}
        of the last 60 days with your websites, services, devices and office kit. We don&apos;t send alerts from it.
        {list?.lastCheckedAt && ` CISA's list was last checked ${timeAgo(list.lastCheckedAt)}.`}
      </p>
      {!list && <p className="text-sm text-warning">We couldn&apos;t compare the list with your assets just now. Reload the page to try again.</p>}
      {list?.lastCheckFailed && <p className="text-sm text-warning">The last check for new entries failed, so a very new one may be missing.</p>}
      {list && !list.allAssets && <p className="text-sm text-warning">This account has more assets than we compare in one go, so some weren&apos;t looked at.</p>}
      {list && list.matches.length === 0 && <p className="text-sm text-cybertext">Nothing on the list matches what we can see on your account. {LIMITS}</p>}
      {list && list.matches.length > 0 && (
        <>
          <ul className="space-y-2">
            {list.matches.map((m) => (
              <Match key={m.cveId} m={m} />
            ))}
          </ul>
          {list.total > list.matches.length && <p className="text-xs text-cybermuted">Showing {list.matches.length} of {list.total}.</p>}
          <p className="text-xs text-cybermuted">{LIMITS}</p>
        </>
      )}
      {list && list.withFix > 0 && (
        <p className="text-xs text-cybermuted">{list.withFix === 1 ? "1 more entry names" : `${list.withFix} more entries name`} something you run that already has the fix.</p>
      )}
    </Card>
  );
}
