"use client";

// For an account that has left the Agency plan: the clients we still hold, so
// it can see them and delete them (/api/clients). Nothing held, nothing shown.

import { useCallback, useEffect, useState } from "react";
import type { KeptClientsAnswer } from "@/lib/clients";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

const FAILED = "Something went wrong. Try again.";

export default function KeptClients({ token }: { token: string | null }) {
  const [kept, setKept] = useState<KeptClientsAnswer["kept"]>([]);
  const [asking, setAsking] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const call = useCallback(async (path: string, method: "GET" | "DELETE") => {
    const res = await fetch(`/api/clients${path}`, { method, headers: { Authorization: `Bearer ${token}` } });
    const body = (await res.json().catch(() => ({}))) as Partial<KeptClientsAnswer> & { error?: string };
    if (!res.ok) throw new Error(body.error ?? FAILED);
    return body;
  }, [token]);

  const load = useCallback(async () => {
    if (!token) return;
    try {
      setKept((await call("", "GET")).kept ?? []);
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [call, token]);
  useEffect(() => {
    void load();
  }, [load]);

  async function remove(id: string) {
    try {
      await call(`/${id}`, "DELETE");
      setAsking(null);
      await load();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  if (error && kept.length === 0) return <Alert variant="danger" role="alert">{error}</Alert>;
  if (kept.length === 0) return null;
  return (
    <section aria-labelledby="kept-clients" className="rounded-xl border border-cyberborder bg-cyberpanel p-5">
      <h2 id="kept-clients" className="text-base font-semibold text-cybertext">Clients you added</h2>
      <p className="mt-1 text-sm text-cybermuted">They&apos;re kept as they were, for if you return to the Agency plan. Deleting one leaves its sites, scans and findings.</p>
      {error && <Alert variant="danger" role="alert" className="mt-3">{error}</Alert>}
      <ul className="mt-3 divide-y divide-cyberborder">
        {kept.map((c) => (
          <li key={c.id} className="flex flex-wrap items-center justify-between gap-2 py-3 text-sm">
            <div className="min-w-0">
              <p className="break-words text-cybertext">{c.name}</p>
              {c.hosts.length > 0 && <p className="break-all text-xs text-cybermuted">{c.hosts.join(", ")}</p>}
            </div>
            {asking === c.id ? (
              <Button variant="danger" size="sm" onClick={() => void remove(c.id)}>Yes, delete {c.name}</Button>
            ) : (
              <Button variant="secondary" size="sm" aria-label={`Delete ${c.name}`} onClick={() => setAsking(c.id)}>Delete</Button>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}
