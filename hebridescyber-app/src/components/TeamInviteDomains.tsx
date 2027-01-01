"use client";

import { useCallback, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { invitable } from "@/lib/inviteDomains";

/** The owner's list of email domains the team takes people from (/api/team/invite-domains). */
export default function TeamInviteDomains({ token, emails }: { token: string; emails: string[] }) {
  /** Null until it's read, and on a server that doesn't have it yet. */
  const [saved, setSaved] = useState<string[] | null>(null);
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const call = useCallback(
    async (domains?: string[]) => {
      try {
        const res = await fetch("/api/team/invite-domains", {
          method: domains ? "PUT" : "GET",
          headers: { Authorization: `Bearer ${token}`, ...(domains && { "Content-Type": "application/json" }) },
          ...(domains && { body: JSON.stringify({ domains }) }),
        });
        const body = (await res.json().catch(() => ({}))) as { domains?: string[]; error?: string };
        if (res.status === 503 && !domains) return;
        if (!res.ok || !body.domains) throw new Error(body.error ?? "Could not load the email domains. Try again.");
        setSaved(body.domains);
        setTyped(body.domains.join(", "));
        if (domains) setMessage(body.domains.length > 0 ? `Saved. Only people at ${body.domains.join(" or ")} can be invited or join.` : "Saved. Anyone can be invited.");
      } catch (err) {
        setError((err as Error).message);
      }
    },
    [token],
  );
  useEffect(() => {
    void call();
  }, [call]);

  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setMessage(null);
    await call(typed.split(/[\s,;]+/).filter(Boolean));
    setBusy(false);
  }

  if (!saved) return error ? <p role="alert" className="mt-5 text-xs text-danger">{error}</p> : null;
  const others = emails.filter((e) => !invitable(e, saved)).length;
  return (
    <form onSubmit={save} className="mt-5 border-t border-cyberborder pt-5">
      <h3 className="text-sm font-semibold text-cybertext">Who can join</h3>
      <p id="invite-domains-help" className="mt-1 text-xs leading-relaxed text-cybermuted">
        List your company&apos;s email domains, and only people with those addresses can be invited, even by an admin. An invitation already sent to another address stops working. Leave it empty to allow anyone.
      </p>
      <label htmlFor="invite-domains" className="mt-3 block text-sm text-cybertext">Email domains</label>
      <div className="mt-1 flex flex-wrap gap-2">
        <input
          id="invite-domains"
          type="text"
          autoCapitalize="none"
          autoComplete="off"
          spellCheck={false}
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
          aria-describedby="invite-domains-help"
          placeholder="example.com, example.org"
          className="w-full min-w-0 flex-1 rounded-md border border-cyberborder bg-cyberbg px-3 py-2 text-sm text-cybertext max-md:min-h-11 max-md:text-base sm:min-w-[200px]"
        />
        <Button type="submit" size="sm" disabled={busy}>Save domains</Button>
      </div>
      {others > 0 && (
        <p className="mt-2 text-xs text-warning">
          {others === 1 ? "1 person already on the team has another address." : `${others} people already on the team have other addresses.`} They stay until you remove them.
        </p>
      )}
      {message && <p role="status" className="mt-2 text-xs text-neon">{message}</p>}
      {error && <p role="alert" className="mt-2 text-xs text-danger">{error}</p>}
    </form>
  );
}
