"use client";

// Whose threats to look at: your own, or an account whose team you're on
// (docs/THREAT-WATCH.md §6.2), so a teammate can approve a risk. Nothing is
// shown to someone on no other team. The server checks membership on every
// request; this only builds the ?account=<owner id> link.

import { useRouter } from "next/navigation";
import { useEffect, useId, useState } from "react";
import { Label } from "@/components/ui/input";

export type Account = { ownerId: string; email: string | null; own: boolean; role?: string; /** An agency whose clients you can open (clientsHttp.ts). */ clients?: boolean };

/** `roles` leaves out the teams where yours isn't one of them. Give it a constant. */
export function AccountPicker({ token, account, path, roles }: { token: string; account: string; path: string; roles?: readonly string[] }) {
  const router = useRouter();
  const teams = useTeamAccounts(token, roles);
  return <AccountSelect teams={teams} account={account} onPick={(id) => router.push(id ? `${path}?account=${encodeURIComponent(id)}` : path)} />;
}

/** The accounts whose teams you're on. Empty until they're read, and when they can't be. */
export function useTeamAccounts(token: string | null, roles?: readonly string[]): Account[] {
  return useTeamAccountsOnceRead(token, roles) ?? NONE;
}

const NONE: Account[] = [];

/** The same, but undefined until they're read. A failed read is none. */
export function useTeamAccountsOnceRead(token: string | null, roles?: readonly string[]): Account[] | undefined {
  const [teams, setTeams] = useState<Account[]>();
  useEffect(() => {
    if (!token) return;
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch("/api/findings/accounts", { headers: { Authorization: `Bearer ${token}` } });
        const body = res.ok ? ((await res.json()) as { accounts?: Account[] }) : {};
        if (!cancelled) setTeams((body.accounts ?? []).filter((a) => !a.own && (!roles || roles.includes(a.role ?? ""))));
      } catch {
        // Your own board still works without the list of teams.
        if (!cancelled) setTeams((known) => known ?? NONE);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [token, roles]);
  return teams;
}

export function AccountSelect({ teams, account, onPick }: { teams: readonly Account[]; account: string; onPick: (ownerId: string) => void }) {
  const id = useId();
  if (teams.length === 0) return null;
  return (
    <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2">
      <Label htmlFor={id}>Account</Label>
      <select
        id={id}
        value={account}
        onChange={(e) => onPick(e.target.value)}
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
