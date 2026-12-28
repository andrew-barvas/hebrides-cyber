"use client";

// Whose a monitored site is, on the Assets page of an Agency account
// (/api/clients/sites). The Clients page does the same for many at once.
import { useId, useState } from "react";
import type { SiteClients } from "@/lib/clients";
import { getSession } from "@/lib/auth";

const FAILED = "Something went wrong. Try again.";
const hostOf = (url: string): string | null => {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
};

/** The names and who has what, or null when they can't be read: then nothing is offered. */
export async function loadSiteClients(): Promise<SiteClients | null> {
  try {
    const session = await getSession();
    const res = await fetch("/api/clients/sites", { headers: { Authorization: `Bearer ${session?.access_token}` } });
    return res.ok ? ((await res.json()) as SiteClients) : null;
  } catch {
    return null;
  }
}

/** Null when it's saved; otherwise what to tell the person. */
export async function saveSiteClient(urls: string[], clientId: string | null): Promise<string | null> {
  try {
    const session = await getSession();
    const res = await fetch("/api/clients/sites", {
      method: "PUT",
      headers: { "Content-Type": "application/json", Authorization: `Bearer ${session?.access_token}` },
      body: JSON.stringify({ hosts: urls.map(hostOf).filter(Boolean), clientId }),
    });
    return res.ok ? null : (((await res.json().catch(() => ({}))) as { error?: string }).error ?? FAILED);
  } catch {
    return FAILED;
  }
}

export function SiteClient({ targetUrl, known, onChange }: { targetUrl: string; known: SiteClients; onChange: () => Promise<void> }) {
  const id = useId();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const now = known.clientOf[hostOf(targetUrl) ?? ""] ?? "";

  async function save(value: string) {
    if (busy) return;
    setBusy(true);
    const problem = await saveSiteClient([targetUrl], value || null);
    setError(problem);
    if (!problem) await onChange();
    setBusy(false);
  }

  return (
    <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11px] text-cybermuted">
      <label htmlFor={id}>
        Client<span className="sr-only">: {targetUrl}</span>
      </label>
      <select
        id={id}
        value={now}
        aria-busy={busy}
        onChange={(e) => void save(e.target.value)}
        className="h-7 min-w-0 max-w-full rounded-md border border-cyberborder bg-cyberbg px-2 text-[11px] text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40 max-md:h-11"
      >
        <option value="">None</option>
        {known.clients
          .filter((c) => !c.archived || c.id === now)
          .map((c) => (
            <option key={c.id} value={c.id}>
              {c.archived ? `${c.name} (archived)` : c.name}
            </option>
          ))}
      </select>
      {error && (
        <span role="alert" className="text-danger">
          {error}
        </span>
      )}
    </div>
  );
}
