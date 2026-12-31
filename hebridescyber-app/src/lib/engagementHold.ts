// Is testing of this host held back by one of the customer's engagements?
//
// An authorisation signed for an engagement is held to it by checkScope. This
// covers what isn't: an authorisation with no engagement, and an ordinary scan
// that uses tools which send test input. Neither may be a way round an
// engagement the customer stopped or paused, or a host they left out of one.
//
// A stop lasts until a later engagement that includes the host has been signed
// (state authorised or beyond). Hosts match exactly, as in the scope guard.
//
// Fail-closed: anything that can't be read is a hold ("unreadable"), never null.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isPaused, isTestable } from "./engagementPauseRules";
import type { EngagementState } from "./exploitability/types";
import { chunk, readAllRows } from "./pagedRead";

export type EngagementHold =
  | { reason: "stopped" | "paused" | "excluded" | "open"; engagementId: string; state: EngagementState }
  | { reason: "unreadable"; engagementId: null; state: null };

const UNREADABLE: EngagementHold = { reason: "unreadable", engagementId: null, state: null };

type EngagementRow = { id: string; state: EngagementState; aborted_at: string | null; created_at: string; customer_paused_at: string | null; team_paused_at: string | null };
type OnHost = EngagementRow & { included: boolean };

const SIGNED: ReadonlySet<EngagementState> = new Set<EngagementState>(["authorised", "in_window", "reported", "closed"]);
const isOpen = (e: OnHost) => e.state !== "closed" && e.state !== "aborted";

/** The owner's engagements that name this host, or null when that can't be read. */
async function engagementsOnHost(admin: SupabaseClient, owner: string, host: string): Promise<OnHost[] | null> {
  try {
    const listed = await readAllRows<{ id: string; engagement_id: string; included: boolean }>(() =>
      admin.from("engagement_scope_hosts").select("id, engagement_id, included").eq("owner", owner).eq("host", host.trim().toLowerCase()).is("removed_at", null),
    );
    if (!listed.ok) return null;
    const ids = [...new Set(listed.rows.map((r) => r.engagement_id))];
    const found: OnHost[] = [];
    for (const part of chunk(ids)) {
      const read = await readAllRows<EngagementRow>(() => admin.from("engagements").select("id, state, aborted_at, created_at, customer_paused_at, team_paused_at").eq("owner", owner).in("id", part));
      if (!read.ok) return null;
      // An exclusion beats an inclusion.
      for (const e of read.rows) found.push({ ...e, included: listed.rows.every((r) => r.engagement_id !== e.id || r.included) });
    }
    return found.length === ids.length ? found : null;
  } catch {
    return null;
  }
}

/**
 * The systems in any of the owner's paused tests. A pause holds a system, not one
 * test of it: another test that covers the same system waits too. Null: it can't
 * be read, so treat every system as paused.
 */
export async function pausedHosts(admin: SupabaseClient, owner: string): Promise<Set<string> | null> {
  try {
    const tests = await readAllRows<EngagementRow>(() => admin.from("engagements").select("id, state, aborted_at, created_at, customer_paused_at, team_paused_at").eq("owner", owner).in("state", ["authorised", "in_window"]));
    if (!tests.ok) return null;
    const out = new Set<string>();
    for (const part of chunk(tests.rows.filter(isPaused).map((e) => e.id))) {
      const hosts = await readAllRows<{ id: string; host: string }>(() => admin.from("engagement_scope_hosts").select("id, host").eq("owner", owner).eq("included", true).in("engagement_id", part).is("removed_at", null));
      if (!hosts.ok) return null;
      for (const h of hosts.rows) out.add(h.host.toLowerCase());
    }
    return out;
  } catch {
    return null;
  }
}

function stillStopped(all: readonly OnHost[]): OnHost | undefined {
  return all.find((e) => {
    if (e.state !== "aborted") return false;
    const at = Date.parse(e.aborted_at ?? "");
    return !all.some((later) => later.included && SIGNED.has(later.state) && Date.parse(later.created_at) > at);
  });
}

/** Why tools that send test input may not run on this host, or null when no engagement forbids it. */
export function activeToolsHold(admin: SupabaseClient, owner: string, host: string): Promise<EngagementHold | null> {
  return holdOn(admin, owner, host, (e) => isOpen(e) && !e.included);
}

/** The same for an authorisation with no engagement, which any open engagement that names the host holds back. */
export function unlinkedAuthorizationHold(admin: SupabaseClient, owner: string, host: string): Promise<EngagementHold | null> {
  return holdOn(admin, owner, host, isOpen);
}

async function holdOn(admin: SupabaseClient, owner: string, host: string, holds: (e: OnHost) => boolean): Promise<EngagementHold | null> {
  const all = await engagementsOnHost(admin, owner, host);
  if (!all) return UNREADABLE;
  const stopped = stillStopped(all);
  if (stopped) return { reason: "stopped", engagementId: stopped.id, state: stopped.state };
  const paused = all.find((e) => e.included && isTestable(e.state) && isPaused(e));
  if (paused) return { reason: "paused", engagementId: paused.id, state: paused.state };
  const open = all.find((e) => holds(e) && !e.included) ?? all.find(holds);
  return open ? { reason: open.included ? "open" : "excluded", engagementId: open.id, state: open.state } : null;
}
