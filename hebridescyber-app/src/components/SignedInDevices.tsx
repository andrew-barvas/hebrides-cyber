"use client";

import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Card, CardDescription, CardTitle } from "@/components/ui/card";

type SignIn = { id: string; device: string | null; signed_in: string; last_active: string; two_step: boolean; current: boolean };

const when = (iso: string) => new Date(iso).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });

/** Where the person is signed in, and a way to end any of it (/api/account/sessions). */
export default function SignedInDevices({ token }: { token: string }) {
  const [signIns, setSignIns] = useState<SignIn[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const res = await fetch("/api/account/sessions", { headers: { Authorization: `Bearer ${token}` } });
      const body = (await res.json()) as { sessions?: SignIn[]; error?: string };
      if (!res.ok) throw new Error(body.error);
      setSignIns(body.sessions ?? []);
    } catch {
      setError("We couldn't load where you're signed in. Try again.");
    }
  }, [token]);

  useEffect(() => {
    void load();
  }, [load]);

  async function end(what: { session: string } | { others: true }) {
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const res = await fetch("/api/account/sessions", {
        method: "DELETE",
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        body: JSON.stringify(what),
      });
      const body = (await res.json().catch(() => ({}))) as { error?: string };
      if (res.ok) setMessage("others" in what ? "Signed out everywhere else." : "Signed out.");
      else setError(body.error ?? "We couldn't sign it out. Try again.");
      await load();
    } catch {
      setError("We couldn't sign it out. Try again.");
    } finally {
      setBusy(false);
    }
  }

  const others = signIns?.filter((s) => !s.current) ?? [];

  return (
    <Card>
      <CardTitle className="mb-4">where you&apos;re signed in</CardTitle>
      <CardDescription>Sign out anything you don&apos;t recognise or no longer use. It loses access straight away.</CardDescription>
      {error && <p role="alert" className="mt-3 text-sm text-danger">{error}</p>}
      {message && <p role="status" className="mt-3 text-sm text-neon">{message}</p>}
      {signIns && signIns.length > 0 && (
        <ul className="mt-4 divide-y divide-cyberborder rounded-lg border border-cyberborder">
          {signIns.map((s) => {
            const name = s.device ?? "Browser not known yet";
            return (
              <li key={s.id} className="flex flex-wrap items-center justify-between gap-2 p-3">
                <div>
                  <p className="text-sm text-cybertext">
                    {name}
                    {s.current && <span className="ml-2 text-xs text-neon">This device</span>}
                  </p>
                  <p className="text-xs text-cybermuted">
                    Signed in {when(s.signed_in)}, last active about {when(s.last_active)}
                    {s.two_step && ", with two-factor"}
                  </p>
                </div>
                {!s.current && (
                  <button type="button" disabled={busy} onClick={() => end({ session: s.id })} aria-label={`Sign out ${name}, signed in ${when(s.signed_in)}`} className="min-h-6 text-xs font-semibold text-danger hover:underline disabled:opacity-40 max-md:min-h-11">
                    Sign out
                  </button>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {others.some((s) => s.device === null) && <p className="mt-2 text-xs text-cybermuted">A new sign-in shows its browser within an hour.</p>}
      {others.length > 1 && (
        <Button variant="secondary" className="mt-4" disabled={busy} onClick={() => end({ others: true })}>
          Sign out everywhere else
        </Button>
      )}
    </Card>
  );
}
