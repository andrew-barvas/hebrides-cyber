"use client";

// Shown above the monitored sites when the plan covers fewer than the account
// has. The customer picks which run (POST /api/account/monitored-sites); the
// rest stay paused, with everything about them kept.
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { getSession } from "@/lib/auth";

export type PausableSite = { id: string; target_url: string; paused: boolean };

export function PausedSites({ sites, places, onSaved }: { sites: readonly PausableSite[]; places: number; onSaved: () => Promise<void> }) {
  const [chosen, setChosen] = useState<ReadonlySet<string>>(() => new Set(sites.filter((s) => !s.paused).map((s) => s.id)));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function toggle(id: string) {
    const next = new Set(chosen);
    if (!next.delete(id)) next.add(id);
    setChosen(next);
  }

  async function save() {
    setBusy(true);
    setError(null);
    try {
      const session = await getSession();
      if (!session) throw new Error("You're signed out. Sign in and try again.");
      const res = await fetch("/api/account/monitored-sites", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${session.access_token}` },
        body: JSON.stringify({ keep: [...chosen] }),
      });
      if (!res.ok) throw new Error(((await res.json().catch(() => ({}))) as { error?: string }).error ?? "That didn't save. Try again.");
      await onSaved();
    } catch (err) {
      setError(err instanceof TypeError ? "That didn't save. Try again." : (err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <fieldset className="mb-4 rounded-md border border-cyberborder p-4">
      <legend className="px-1 text-sm font-semibold text-warning">Some of your sites are paused</legend>
      <p className="text-sm text-cybermuted">
        Your plan covers {places} of your {sites.length} sites. The others aren&apos;t scanned on a schedule. Nothing about them has been deleted, and they start again when your plan has room. Choose which {places === 1 ? "one" : places} to scan:
      </p>
      <div className="mt-3 space-y-2">
        {sites.map((s) => (
          <label key={s.id} className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={chosen.has(s.id)} disabled={busy} onChange={() => toggle(s.id)} />
            <span className="break-all">{s.target_url}</span>
          </label>
        ))}
      </div>
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <Button variant="secondary" disabled={busy || chosen.size !== places} onClick={() => void save()}>
          Save choice
        </Button>
        <span className="text-xs text-cybermuted">
          {chosen.size} of {places} chosen
        </span>
      </div>
      {error && (
        <p role="alert" className="mt-2 text-sm text-danger">
          {error}
        </p>
      )}
    </fieldset>
  );
}
