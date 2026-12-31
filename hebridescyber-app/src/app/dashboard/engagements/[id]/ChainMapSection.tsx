"use client";

// The attack path map on the customer's engagement page: how separate weaknesses
// could combine to reach a worse outcome, and the fewest fixes that close every path
// (docs/EXPLOITABILITY-ENGINE.md §3.5). It reads stored scan results through
// /api/exploitability/chains, and neither loading nor updating it sends anything to
// a system in scope.
//
// An empty map must never read as "safe": it always says what it couldn't cover.
//
// Labels and types only from src/lib/exploitability: load.ts is server code.
import { useCallback, useEffect, useState } from "react";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { canAnalyse, formatWhen } from "@/lib/engagementStatus";
import { CAPABILITY_LABELS } from "@/lib/exploitability/chains/narrative";
import { BAND_LABEL } from "@/lib/exploitability/labels";
import { PRECONDITION_VOCABULARY } from "@/lib/exploitability/preconditions/vocabulary";
import type { ChainSet, EngagementState, ExploitChain, ExploitabilityBand, ScopeRefusal } from "@/lib/exploitability/types";
import { cn } from "@/lib/utils";

type StoredMap = { chainSet: ChainSet; createdAt: string };
type Load = { kind: "loading" } | { kind: "hidden" } | { kind: "error" } | { kind: "ready"; map: StoredMap | null };

const FIRST_PATHS = 10;

const REFUSED: Readonly<Record<ScopeRefusal, string>> = {
  engagement_not_found: "the engagement couldn't be found",
  engagement_paused: "testing is paused",
  engagement_not_in_window: "the engagement's window isn't open",
  engagement_expired: "the engagement has expired",
  outside_testing_window: "it's outside the agreed testing times",
  engagement_state_disallows: "the engagement isn't at the right stage",
  host_not_in_scope: "it isn't in the agreed scope",
  host_explicitly_excluded: "it's listed as out of scope",
  domain_not_verified: "its ownership isn't verified",
  authorization_missing: "it has no authorisation",
  authorization_expired_or_revoked: "its authorisation has ended",
  lookup_failed: "it couldn't be checked",
};

const BAND_CLASS: Readonly<Record<ExploitabilityBand, string>> = {
  reproduced: "text-danger",
  likely: "text-danger",
  plausible: "text-warning",
  theoretical: "text-cybermuted",
  not_exploitable_as_observed: "text-neon",
};

const capital = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
const joined = (items: readonly string[]) => (items.length <= 1 ? (items[0] ?? "") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`);
const isOpen = (c: ExploitChain) => !c.brokenAt && !c.truncatedAtScopeBoundary;

const BOX = "min-w-0 flex-1 rounded-md border p-3 text-sm";
/** Down on a phone, across on a wide screen. Decoration: the list order already says it. */
function Arrow() {
  return (
    <span aria-hidden="true" className="shrink-0 self-center text-cybermuted">
      <span className="lg:hidden">↓</span>
      <span className="hidden lg:inline">→</span>
    </span>
  );
}

function Path({ chain, number }: { chain: ExploitChain; number: number }) {
  const outcome = CAPABILITY_LABELS[chain.reaches];
  const item = "flex min-w-0 flex-1 flex-col gap-2 lg:flex-row";
  return (
    <div className="space-y-2 border-t border-cyberborder pt-4">
      <h4 className="font-medium">
        Path {number}: {outcome}
      </h4>
      {chain.brokenAt && (
        <p className="text-sm text-neon">
          Closed at step {chain.brokenAt.step + 1}: &quot;{PRECONDITION_VOCABULARY[chain.brokenAt.condition].label}&quot; isn&apos;t true here. If that changes, the path opens.
        </p>
      )}
      {!chain.brokenAt && chain.truncatedAtScopeBoundary && <p className="text-sm text-cybermuted">This path needs something we didn&apos;t find in scope. It could be on a system you listed as out of scope, so we can&apos;t say whether it&apos;s complete.</p>}
      <ol aria-label={`Path ${number}: ${outcome}`} className="flex flex-col gap-2 lg:flex-row">
        <li className={cn(BOX, "border-cyberborder text-cybermuted")}>The public internet</li>
        {chain.steps.map((s, i) => (
          <li key={`${s.host}|${s.checkId}`} className={item}>
            <Arrow />
            <div className={cn(BOX, chain.brokenAt?.step === i ? "border-neon/40" : "border-cyberborder")}>
              <p className="break-words font-medium">{s.title}</p>
              <p className="break-all text-xs text-cybermuted">{s.host}</p>
              <p className="mt-1 text-xs">Could give {joined(s.gains.map((g) => CAPABILITY_LABELS[g]))}</p>
              <p className={cn("mt-1 text-xs", BAND_CLASS[s.band])}>
                <span className="sr-only">Exploitability: </span>
                {BAND_LABEL[s.band]}
              </p>
            </div>
          </li>
        ))}
        <li className={item}>
          <Arrow />
          <div className={cn(BOX, "font-medium", isOpen(chain) ? "border-danger/40 text-danger" : "border-cyberborder text-cybermuted")}>{capital(outcome)}</div>
        </li>
      </ol>
    </div>
  );
}

function FixFirst({ map }: { map: ChainSet }) {
  if (map.chokepoints.length === 0) return null;
  const titles = new Map(map.chains.flatMap((c) => c.steps.map((s) => [`${s.host}|${s.checkId}`, s.title] as const)));
  return (
    <div className="space-y-2">
      <h3 className="font-semibold">Fix these first</h3>
      <ul aria-label="Fix these first" className="space-y-3">
        {map.chokepoints.map((c) => (
          <li key={c.reaches} className="rounded-md border border-warning/40 p-3 text-sm">
            <ul className="list-disc space-y-1 pl-5">
              {c.findings.map((f) => (
                <li key={`${f.host}|${f.checkId}`}>
                  <span className="break-words font-medium">{titles.get(`${f.host}|${f.checkId}`) ?? f.checkId}</span> <span className="text-cybermuted">on <span className="break-words">{f.host}</span></span>
                </li>
              ))}
            </ul>
            <p className="mt-2">
              Fixing {c.findings.length === 1 ? "this" : `these ${c.findings.length}`} closes {c.chainsBroken === 1 ? "the only open path" : `all ${c.chainsBroken} open paths`} to {CAPABILITY_LABELS[c.reaches]}
              {map.truncated ? " that we found" : ""}.
            </p>
          </li>
        ))}
      </ul>
    </div>
  );
}

function Coverage({ map }: { map: ChainSet }) {
  const c = map.coverage;
  return (
    <div className="space-y-1 text-sm text-cybermuted">
      {map.truncated && <Alert variant="warning">This map is incomplete: there was more to work through than one map holds. There may be other paths.</Alert>}
      {c && c.checked.length > 0 && (
        <p>
          Built from the latest results for <span className="break-words">{joined(c.checked.map((h) => `${h.host} (${formatWhen(h.assessedAt)})`))}</span>.
        </p>
      )}
      {c && c.withoutFindings.length > 0 && (
        <p>
          Nothing to map for <span className="break-words">{joined(c.withoutFindings)}</span>: either not scanned yet, or the scan found nothing to rate.
        </p>
      )}
      {c?.refused.map((r) => (
        <p key={r.host} className="break-words">
          Not included: {r.host}, because {REFUSED[r.reason]}.
        </p>
      ))}
    </div>
  );
}

export default function ChainMapSection({ engagementId, accessToken, state }: { engagementId: string; accessToken: string; state: EngagementState }) {
  const [load, setLoad] = useState<Load>({ kind: "loading" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showAll, setShowAll] = useState(false);

  const read = useCallback(async () => {
    const r = await fetch(`/api/exploitability/chains?engagementId=${engagementId}`, { headers: { Authorization: `Bearer ${accessToken}` } }).catch(() => null);
    if (r?.ok) setLoad({ kind: "ready", map: ((await r.json()) as { latest: StoredMap | null }).latest });
    // No plan for it, or the tables aren't there yet: the feature isn't available, which isn't a fault to report.
    else setLoad({ kind: r && [403, 404, 503].includes(r.status) ? "hidden" : "error" });
  }, [engagementId, accessToken]);

  useEffect(() => {
    void read();
  }, [read]);

  async function update() {
    setBusy(true);
    setError(null);
    const r = await fetch("/api/exploitability/chains", {
      method: "POST",
      headers: { Authorization: `Bearer ${accessToken}`, "Content-Type": "application/json" },
      body: JSON.stringify({ engagementId }),
    }).catch(() => null);
    setBusy(false);
    if (!r?.ok) return setError(r?.status === 429 ? "Too many updates in the last hour. Try again later." : "The map couldn't be worked out. Try again.");
    const { chainSet } = (await r.json()) as { chainSet: ChainSet };
    setShowAll(false);
    setLoad({ kind: "ready", map: { chainSet, createdAt: new Date().toISOString() } });
  }

  if (load.kind === "error") return <p className="mt-6 text-sm text-cybermuted">The attack path map couldn&apos;t be loaded. Refresh to try again.</p>;
  if (load.kind !== "ready") return null;
  const updatable = canAnalyse(state);
  if (!load.map && !updatable) return null;

  const map = load.map?.chainSet;
  const chains = map?.chains ?? [];
  const shown = showAll ? chains : chains.slice(0, FIRST_PATHS);
  const open = chains.filter(isOpen).length;

  return (
    <section className="mt-6 space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="max-w-2xl space-y-1">
          <h2 className="text-lg font-semibold">Attack paths</h2>
          <p className="text-sm text-cybermuted">How separate weaknesses could combine into something worse. It&apos;s worked out from scan results we already hold, so updating it sends nothing to your systems.</p>
          {load.map && <p className="text-sm text-cybermuted">Last updated {formatWhen(load.map.createdAt)}.</p>}
        </div>
        {updatable && (
          <Button variant="secondary" disabled={busy} onClick={() => void update()}>
            {busy ? "Working it out…" : map ? "Update the map" : "Map the attack paths"}
          </Button>
        )}
      </div>

      {error && (
        <p role="alert" className="text-sm text-danger">
          {error}
        </p>
      )}

      {map && (
        <>
          <FixFirst map={map} />
          {open === 0 && (
            <p className="text-sm">
              No open paths found. The map covers exposed files, keys left in scripts, open folders, default admin pages, outdated browser libraries and loose cross-site rules, so this doesn&apos;t prove there isn&apos;t one.
            </p>
          )}
          <Coverage map={map} />
          {chains.length > 0 && (
            <div className="space-y-4">
              <h3 className="font-semibold">
                {chains.length} path{chains.length === 1 ? "" : "s"}, {open} open
              </h3>
              {shown.map((c, i) => (
                <Path key={c.id} chain={c} number={i + 1} />
              ))}
              {chains.length > shown.length && (
                <Button variant="ghost" onClick={() => setShowAll(true)}>
                  Show {chains.length - shown.length} more
                </Button>
              )}
            </div>
          )}
        </>
      )}
    </section>
  );
}
