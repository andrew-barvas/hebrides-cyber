"use client";

// Whose threats to look at: your own, or an account whose team you're on
// (docs/THREAT-WATCH.md §6.2), so a teammate can approve a risk. Nothing is
// shown to someone on no other team. The server checks membership on every
// request; this only builds the ?account=<owner id> link.

import { useRouter } from "next/navigation";
import { useEffect, useId, useState } from "react";
import { Label } from "@/components/ui/input";

type Account = { ownerId: string; email: string | null; own: boolean; role?: string };

/** `roles` leaves out the teams where yours isn't one of them. Give it a constant. */
export function AccountPicker({ token, account, path, roles }: { token: string; account: string; path: string; roles?: readonly string[] }) {
  const id = useId();
  const router = useRouter();
  const [teams, setTeams] = useState<Account[]>([]);
  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch("/api/findings/accounts", { headers: { Authorization: `Bearer ${token}` } });
        const body = res.ok ? ((await res.json()) as { accounts?: Account[] }) : {};
        if (!cancelled) setTeams((body.accounts ?? []).filter((a) => !a.own && (!roles || roles.includes(a.role ?? ""))));
      } catch {
        // Your own board still works without the list of teams.
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [token, roles]);
  if (teams.length === 0) return null;
  return (
    <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2">
      <Label htmlFor={id}>Account</Label>
      <select
        id={id}
        value={account}
        onChange={(e) => router.push(e.target.value ? `${path}?account=${encodeURIComponent(e.target.value)}` : path)}
        className="h-8 min-w-0 max-w-full rounded-md max-md:h-11 border border-cyberborder bg-cyberbg px-2 text-sm text-cybertext focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40"
      >
        <option value="">Yours</option>
        {teams.map((a) => (
          <option key={a.ownerId} value={a.ownerId}>
            {a.email ?? a.ownerId}
          </option>
        ))}
      </select>
    </div>
  );
}
