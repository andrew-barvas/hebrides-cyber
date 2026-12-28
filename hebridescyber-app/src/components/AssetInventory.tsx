"use client";

// Renders asset_inventory (022_asset_inventory.sql), populated as a
// best-effort side effect of every completed scan by
// src/lib/assetInventory.ts's syncAssetInventory(). Grouped by target_url
// so each scanned domain shows its own CMS/cloud hints with its discovered
// subdomains nested underneath — same self-contained "fetch via the anon
// client, RLS-scoped" pattern as FleetOverview.tsx. Hosts we found wait for the
// customer to accept or reject them (migration 122, /api/estate/review).

import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import type { Decision, ReviewState } from "@/lib/hostReview";
import { readAllRows } from "@/lib/pagedRead";
import { supabase } from "@/lib/supabaseClient";

type AssetRow = {
  id: string;
  target_url: string;
  hostname: string;
  kind: "domain" | "subdomain";
  cms_type: string | null;
  cloud_hints: string[];
  last_seen_at: string;
  review_state: ReviewState;
};

type TargetGroup = {
  targetUrl: string;
  domain: AssetRow | null;
  subdomains: AssetRow[];
};

function groupByTarget(rows: AssetRow[]): TargetGroup[] {
  const map = new Map<string, TargetGroup>();
  for (const row of rows) {
    let group = map.get(row.target_url);
    if (!group) {
      group = { targetUrl: row.target_url, domain: null, subdomains: [] };
      map.set(row.target_url, group);
    }
    if (row.kind === "domain") group.domain = row;
    else group.subdomains.push(row);
  }
  return [...map.values()];
}

export default function AssetInventory({ token }: { token: string }) {
  const [rows, setRows] = useState<AssetRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadFailed, setLoadFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const read = await readAllRows<AssetRow>(() => supabase.from("asset_inventory").select("id, target_url, hostname, kind, cms_type, cloud_hints, last_seen_at, review_state"));
    setLoadFailed(!read.ok);
    // "domain" < "subdomain": the parent row comes first within each group.
    if (read.ok) setRows(read.rows.sort((a, b) => a.target_url.localeCompare(b.target_url) || a.kind.localeCompare(b.kind)));
    setLoading(false);
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  async function decide(hosts: AssetRow[], decision: Decision) {
    setBusy(true);
    setError(null);
    try {
      // The route takes 100 at a time.
      for (let i = 0; i < hosts.length; i += 100) {
        const res = await fetch("/api/estate/review", {
          method: "POST",
          headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ ids: hosts.slice(i, i + 100).map((h) => h.id), decision }),
        });
        if (!res.ok) throw new Error(((await res.json().catch(() => ({}))) as { error?: string }).error);
      }
    } catch (err) {
      setError((err as Error).message || "That didn't save. Try again in a minute.");
    }
    await load();
    setBusy(false);
  }

  if (loading) {
    return <p className="font-mono text-sm text-cybermuted">// loading…</p>;
  }

  if (loadFailed && rows.length === 0) {
    return <p className="text-sm text-danger">Your assets couldn&apos;t be loaded. Refresh to try again.</p>;
  }

  if (rows.length === 0) {
    return <p className="text-sm text-cybertext/50">No assets discovered yet — run a scan to populate your inventory.</p>;
  }

  // Any account's hosts can be in the list (a team member sees the owner's), so a bulk decision is per site.
  const waiting = groupByTarget(rows.filter((r) => r.review_state === "candidate"));
  const rejected = rows.filter((r) => r.review_state === "rejected");
  const others = rows.filter((r) => r.review_state === "third_party");
  const groups = groupByTarget(rows.filter((r) => r.review_state === "accepted"));

  return (
    <div className="space-y-4">
      {error && (
        <p role="alert" className="text-sm text-danger">
          {error}
        </p>
      )}
      {waiting.length > 0 && (
        <section aria-labelledby="found-heading" className="rounded-xl border border-warning/40 bg-cyberpanel p-4">
          <h3 id="found-heading" className="text-sm font-semibold text-cybertext">
            Are these yours?
          </h3>
          <p className="mt-1 text-sm text-cybermuted">
            We found these under your domains. Until you accept one, we only check its public records, its certificate and whether it points at a cloud service that has been deleted. Once you do, your scans check it as a website too. If it belongs to a supplier, say it&apos;s someone else&apos;s. Reject it and we leave it alone.
          </p>
          {waiting.map((group) => (
            <div key={group.targetUrl} className="mt-3 border-t border-cyberborder pt-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="break-all text-xs text-cybermuted">Found from {group.targetUrl}</span>
                {group.subdomains.length > 1 && (
                  <Button size="sm" variant="secondary" disabled={busy} onClick={() => void decide(group.subdomains, "accepted")}>
                    Accept all {group.subdomains.length}
                  </Button>
                )}
              </div>
              <ul className="mt-2 divide-y divide-cyberborder">
                {group.subdomains.map((h) => (
                  <li key={h.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                    <span className="break-all font-mono text-sm text-cybertext">{h.hostname}</span>
                    <span className="flex flex-wrap gap-2">
                      <Button size="sm" disabled={busy} aria-label={`Accept ${h.hostname}`} onClick={() => void decide([h], "accepted")}>
                        Accept
                      </Button>
                      <Button size="sm" variant="ghost" disabled={busy} aria-label={`${h.hostname} is someone else's`} onClick={() => void decide([h], "third_party")}>
                        Someone else&apos;s
                      </Button>
                      <Button size="sm" variant="ghost" disabled={busy} aria-label={`Reject ${h.hostname}`} onClick={() => void decide([h], "rejected")}>
                        Reject
                      </Button>
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </section>
      )}
      {groups.map((group) => (
        <div key={group.targetUrl} className="rounded-xl border border-cyberborder bg-cyberpanel p-4">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-sm text-cybertext">{group.domain?.hostname ?? group.targetUrl}</span>
            {group.domain?.cms_type && (
              <span className="rounded-full border border-neon/30 bg-neon/10 px-2 py-0.5 text-xs text-neon">{group.domain.cms_type}</span>
            )}
            {group.domain?.cloud_hints.map((hint) => (
              <span key={hint} className="rounded-full border border-cyberborder bg-cyberbg px-2 py-0.5 text-xs text-cybertext/60">
                {hint}
              </span>
            ))}
            {group.subdomains.length > 0 && (
              <span className="text-xs text-cybermuted">
                {group.subdomains.length} subdomain{group.subdomains.length === 1 ? "" : "s"}
              </span>
            )}
          </div>
          {group.subdomains.length > 0 && (
            <ul className="mt-3 flex flex-wrap gap-x-4 gap-y-1 border-t border-cyberborder pt-3">
              {group.subdomains.map((s) => (
                <li key={s.id} className="font-mono text-xs text-cybertext/60">
                  {s.hostname}
                </li>
              ))}
            </ul>
          )}
        </div>
      ))}
      {(
        [
          ["Someone else's", others, "We only read their public records and certificate. We never scan them as websites."],
          ["Rejected", rejected, "We don't check these or tell you about them."],
        ] as const
      ).filter(([, hosts]) => hosts.length > 0).map(([title, hosts, about]) => (
        <details key={title} className="text-sm">
          <summary className="cursor-pointer py-1 text-cybermuted">
            {title} ({hosts.length})
          </summary>
          <p className="mt-1 text-xs text-cybermuted">{about}</p>
          <ul className="mt-2 space-y-1">
            {hosts.map((h) => (
              <li key={h.id} className="flex flex-wrap items-center justify-between gap-2">
                <span className="break-all font-mono text-xs text-cybertext/60">{h.hostname}</span>
                <Button size="sm" variant="ghost" disabled={busy} aria-label={`Accept ${h.hostname} after all`} onClick={() => void decide([h], "accepted")}>
                  Accept after all
                </Button>
              </li>
            ))}
          </ul>
        </details>
      ))}
    </div>
  );
}
