"use client";

// The Changes tab under Assets: everything that differed between scans, newest
// first (GET /api/estate/history). A failed load says so, and scans that
// couldn't check something are listed: neither may read as "nothing changed".
import { useEffect, useState } from "react";
import { Card, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { SegmentedControl } from "@/components/ui/segmented-control";
import type { ChangeKind, SiteChange, SiteGap } from "@/lib/siteChanges";

type Days = "7" | "30" | "90";
type History = { changes: SiteChange[]; gaps: SiteGap[]; since: string; truncated: boolean };
type State = { kind: "loading" } | { kind: "error" } | { kind: "ready"; history: History };

const WINDOWS: readonly { value: Days; label: string }[] = [
  { value: "7", label: "7 days" },
  { value: "30", label: "30 days" },
  { value: "90", label: "90 days" },
];
const LABEL: Record<ChangeKind, string> = { host: "Hostnames", certificate: "Certificates", dns: "DNS", software: "Software", port: "Ports" };
const KINDS = Object.keys(LABEL) as ChangeKind[];
const PAGE = 50;

const day = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });

export default function SiteHistory({ token }: { token: string | null }) {
  const [days, setDays] = useState<Days>("30");
  const [state, setState] = useState<State>({ kind: "loading" });
  const [kind, setKind] = useState<ChangeKind | "">("");
  const [site, setSite] = useState("");
  const [shown, setShown] = useState(PAGE);

  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    fetch(`/api/estate/history?days=${days}`, { headers: { Authorization: `Bearer ${token}` } })
      .then(async (res): Promise<State> => (res.ok ? { kind: "ready", history: (await res.json()) as History } : { kind: "error" }))
      .catch((): State => ({ kind: "error" }))
      .then((next) => {
        if (!cancelled) setState(next);
      });
    return () => {
      cancelled = true;
    };
  }, [token, days]);

  const wanted = site.trim().toLowerCase();
  const matches = (s: string, kinds: ChangeKind[]) => s.includes(wanted) && (!kind || kinds.includes(kind));

  let body: React.ReactNode;
  if (state.kind === "loading") body = <p className="text-sm text-cybermuted">Loading…</p>;
  else if (state.kind === "error") {
    body = (
      <p role="alert" className="text-sm text-danger">
        Couldn&apos;t load the history. Refresh to try again.
      </p>
    );
  } else {
    const changes = state.history.changes.filter((c) => matches(c.site, [c.kind]));
    const gaps = state.history.gaps.filter((g) => matches(g.site, g.kinds));
    body = (
      <div className="space-y-4">
        {state.history.truncated && <p className="text-sm text-warning">You have a lot of scans, so this only goes back to {day(state.history.since)}.</p>}
        {changes.length === 0 ? (
          <p className="text-sm text-cybermuted">{wanted || kind ? "No changes match." : "No changes seen between your scans in this time."}</p>
        ) : (
          <ul className="divide-y divide-cyberborder">
            {changes.slice(0, shown).map((c, i) => (
              <li key={`${c.at} ${c.site} ${c.text} ${i}`} className="py-3 text-sm">
                <p className="text-cybertext wrap-anywhere">{c.text}</p>
                <p className="mt-0.5 text-xs text-cybermuted wrap-anywhere">
                  {c.site} · {LABEL[c.kind]} · <time dateTime={c.at}>{day(c.at)}</time>
                </p>
              </li>
            ))}
          </ul>
        )}
        {changes.length > shown && (
          <button type="button" onClick={() => setShown(shown + PAGE)} className="min-h-6 text-sm font-medium text-neon hover:underline max-md:min-h-11">
            Show more ({changes.length - shown} left)
          </button>
        )}
        {gaps.length > 0 && (
          <details>
            <summary className="min-h-6 cursor-pointer text-sm font-medium text-warning max-md:min-h-11">
              {gaps.length} {gaps.length === 1 ? "scan" : "scans"} couldn&apos;t check everything
            </summary>
            <ul className="mt-2 space-y-1 text-xs text-cybermuted">
              {gaps.slice(0, PAGE).map((g) => (
                <li key={`${g.at} ${g.site}`} className="wrap-anywhere">
                  {day(g.at)}, {g.site}: {g.kinds.map((k) => LABEL[k].replace(/^[A-Z](?=[a-z])/, (l) => l.toLowerCase())).join(", ")} not checked
                </li>
              ))}
              {gaps.length > PAGE && <li>And {gaps.length - PAGE} more.</li>}
            </ul>
          </details>
        )}
      </div>
    );
  }

  return (
    <Card>
      <CardHeader>
        <div className="min-w-0">
          <CardTitle as="h2">change history</CardTitle>
          <CardDescription className="mt-1">
            Each scan compared with the one before it. If a check fails we say so and compare with the last one that worked. DNS records that appear or disappear are sent as alerts, not listed here.
          </CardDescription>
        </div>
        <SegmentedControl aria-label="Time window" value={days} onChange={setDays} options={WINDOWS} />
      </CardHeader>
      <div className="mb-4 flex flex-wrap gap-3">
        <label className="min-w-0 flex-1 basis-48 text-xs text-cybermuted">
          Site
          <Input className="mt-1" value={site} onChange={(e) => setSite(e.target.value)} placeholder="Filter by site" />
        </label>
        <label className="flex-1 basis-40 text-xs text-cybermuted">
          Type of change
          <select
            value={kind}
            onChange={(e) => setKind(e.target.value as ChangeKind | "")}
            className="mt-1 block h-10 w-full rounded-md border border-cyberborder bg-cyberdark px-3 text-sm text-cybertext focus-visible:outline-solid focus-visible:outline-2 focus-visible:outline-neon max-md:h-11"
          >
            <option value="">All</option>
            {KINDS.map((k) => (
              <option key={k} value={k}>
                {LABEL[k]}
              </option>
            ))}
          </select>
        </label>
      </div>
      {body}
    </Card>
  );
}
