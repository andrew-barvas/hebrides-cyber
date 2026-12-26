"use client";

import { useEffect, useState } from "react";
import { rightsFor, type AccountRights } from "./accountRights";

export type SharedAccount = { ownerId: string; email: string | null; role: string; ticketing?: boolean };

/** The team accounts this person is on, by owner, or null when they couldn't be read. */
export async function loadSharedAccounts(token: string): Promise<Map<string, SharedAccount> | null> {
  try {
    const res = await fetch("/api/findings/accounts", { headers: { Authorization: `Bearer ${token}` } });
    if (!res.ok) return null;
    const { accounts } = (await res.json()) as { accounts: Array<SharedAccount & { own: boolean }> };
    return new Map(accounts.filter((a) => !a.own).map((a) => [a.ownerId, a]));
  } catch {
    return null;
  }
}

export type AccountAccess = {
  /** "unknown": it's someone else's, and we couldn't find out what this person may do. */
  state: "own" | "shared" | "loading" | "unknown";
  role: string | null;
  ownerEmail: string | null;
  /** On a shared account: its owner has a ticket tracker connected. */
  ticketing: boolean;
  can: AccountRights;
};

/**
 * What the signed-in person may do on `ownerId`'s account. Nothing is offered on
 * someone else's until their role is known. A null owner reads as their own: the
 * page hasn't loaded yet, or couldn't tell, and the server still decides.
 */
export function useAccountRights(ownerId: string | null, userId: string, token: string | null): AccountAccess {
  const [found, setFound] = useState<{ ownerId: string; account: SharedAccount | null } | null>(null);
  const shared = ownerId !== null && ownerId !== userId;

  useEffect(() => {
    if (!shared || !token) return;
    let cancelled = false;
    void loadSharedAccounts(token).then((accounts) => {
      if (!cancelled) setFound({ ownerId, account: accounts?.get(ownerId) ?? null });
    });
    return () => {
      cancelled = true;
    };
  }, [shared, ownerId, token]);

  if (!shared) return { state: "own", role: "owner", ownerEmail: null, ticketing: false, can: rightsFor("owner") };
  if (found?.ownerId !== ownerId) return { state: "loading", role: null, ownerEmail: null, ticketing: false, can: rightsFor(null) };
  if (!found.account) return { state: "unknown", role: null, ownerEmail: null, ticketing: false, can: rightsFor(null) };
  return { state: "shared", role: found.account.role, ownerEmail: found.account.email, ticketing: found.account.ticketing === true, can: rightsFor(found.account.role) };
}
