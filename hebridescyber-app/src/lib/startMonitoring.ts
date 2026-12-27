// Starts scheduled scans for a site as soon as it is both proved and paid for
// (SC-13). The scheduler reads monitored_targets, so before this a customer
// could prove a site, pay, and not be scanned until they found "Add site".
//
// Called from both sides, because either can come last: verify-ownership.ts
// when a proof succeeds, and the Stripe webhook when a checkout completes. Also
// by POST /api/v1/sites, for a site already proved, and when a trial starts. Not
// from later subscription events: a site the customer has removed must not come
// back at every renewal.
//
// Safe to repeat: a site already monitored is left alone. It never adds a site
// without a current proof, and never goes over the plan's limit.
import type { SupabaseClient } from "@supabase/supabase-js";
import { loadOffLimits } from "./assetRegister/ownershipStore";
import { syncMonitoredHosts } from "./assetRegister/store";
import { logAuditEvent } from "./audit";
import { sitesAllowed } from "./entitlements";
import { readAllRows, type ReadAll } from "./pagedRead";
import { readRunningSites } from "./siteLimits";
import { isLookoutPlan, isSubscriptionPlan } from "./planAccess";
import { isVerificationCurrent } from "./verificationExpiry";

export type MonitoringStatus =
  /** Every site asked about is monitored now. */
  | "monitored"
  /** No active subscription. */
  | "no_plan"
  /** Lookout: nothing is checked until the onboarding call agrees the scope. */
  | "by_arrangement"
  /** At least one proved site didn't fit in the plan. */
  | "at_limit"
  /** Nothing here has a current proof. */
  | "not_proved";

export type MonitoringResult = {
  status: MonitoringStatus;
  /** Hostnames added by this call. */
  added: string[];
  /** Sites the plan allows. */
  limit: number;
};

type TargetRow = { id: string; target_url: string; created_at: string };
type ProofRow = { id: string; domain: string; verified_at: string | null; expires_at: string | null };

function rowsOf<T>(what: string, read: ReadAll<T>): T[] {
  if (!read.ok) throw new Error(`could not read ${what}: ${read.error.message}`);
  return read.rows;
}

function hostOf(url: string): string | null {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/** www.example.com for example.com, and the other way round. */
export function twinOf(host: string): string {
  return host.startsWith("www.") ? host.slice(4) : `www.${host}`;
}

/**
 * Pure: which proved hosts to add, newest proof first, and whether any didn't
 * fit. example.com and www.example.com count as one site when both are proved,
 * so one website doesn't use up two places.
 */
export function chooseSites(proved: readonly string[], monitored: ReadonlySet<string>, free: number, only?: string): { add: string[]; atLimit: boolean } {
  const provedSet = new Set(proved);
  const watched = new Set(monitored);
  const add: string[] = [];
  let atLimit = false;
  for (const host of proved) {
    if (only !== undefined && host !== only) continue;
    const twin = twinOf(host);
    // An unproved twin isn't scanned, so it doesn't cover this one.
    if (watched.has(host) || (watched.has(twin) && provedSet.has(twin))) continue;
    if (add.length >= free) {
      atLimit = true;
      continue;
    }
    add.push(host);
    watched.add(host);
  }
  return { add, atLimit };
}

/**
 * Adds the owner's proved sites to monitoring, or just `domain` when given.
 * Throws when a read or write fails, so the caller decides what that means.
 */
export async function startMonitoring(sb: SupabaseClient, owner: string, options: { via: "proof" | "checkout" | "api" | "trial"; domain?: string }): Promise<MonitoringResult> {
  const { data: sub, error: subError } = await sb.from("subscriptions").select("plan, status, source").eq("owner", owner).maybeSingle();
  if (subError) throw new Error(`could not read the subscription: ${subError.message}`);
  if (!sub || sub.status !== "active" || !isSubscriptionPlan(sub.plan)) return { status: "no_plan", added: [], limit: 0 };
  const limit = sitesAllowed(sub.plan, sub.source);
  if (isLookoutPlan(sub.plan)) return { status: "by_arrangement", added: [], limit };

  const readTargets = () => readAllRows<TargetRow>(() => sb.from("monitored_targets").select("id, target_url, created_at").eq("owner", owner));
  const [proofRead, targetRead, offLimitsRead] = await Promise.all([
    readAllRows<ProofRow>(() => sb.from("verifications").select("id, domain, verified_at, expires_at").eq("owner", owner)),
    readTargets(),
    loadOffLimits(sb, owner),
  ]);
  const offLimits = new Set(rowsOf("ownership marks", offLimitsRead).map((a) => a.asset_key));
  const only = options.domain?.toLowerCase();
  const proved = rowsOf("proofs", proofRead)
    // A site marked as not to be tested isn't started, whatever its proof (UP-02).
    .filter((p) => isVerificationCurrent(p) && !offLimits.has(p.domain.toLowerCase()))
    .sort((a, b) => Date.parse(b.verified_at ?? "") - Date.parse(a.verified_at ?? ""))
    .map((p) => p.domain.toLowerCase());
  if (proved.length === 0 || (only !== undefined && !proved.includes(only))) return { status: "not_proved", added: [], limit };

  const targets = rowsOf("monitored sites", targetRead);
  const monitored = new Set(targets.map((t) => hostOf(t.target_url)).filter((h): h is string => h !== null));
  const { add, atLimit } = chooseSites(proved, monitored, Math.max(0, limit - targets.length), only);

  const addedIds = new Map<string, string>();
  for (const host of add) {
    const { data, error } = await sb.from("monitored_targets").insert({ owner, target_url: `https://${host}` }).select("id").single();
    // 23505: the other caller, or the customer, added it at the same moment.
    if (error && error.code !== "23505") throw new Error(`could not add a monitored site: ${error.message}`);
    if (!error) addedIds.set((data as { id: string }).id, host);
  }
  if (addedIds.size === 0) {
    // On the list but paused, because the plan covers fewer: it won't be scanned.
    const running = new Set((await readRunningSites<TargetRow>(sb, [owner], "id, target_url")).map((t) => hostOf(t.target_url)));
    const paused = (only === undefined ? proved : [only]).some((h) => !running.has(h) && !running.has(twinOf(h)));
    return { status: atLimit || paused ? "at_limit" : "monitored", added: [], limit };
  }

  // The service role skips the database's limit check, so two calls at once
  // could each see the last free place. Whoever came after the limit gives way.
  const now = rowsOf("monitored sites", await readTargets()).sort((a, b) => a.created_at.localeCompare(b.created_at) || a.id.localeCompare(b.id));
  const over = now.slice(limit).filter((t) => addedIds.has(t.id));
  for (const t of over) {
    const { error } = await sb.from("monitored_targets").delete().eq("id", t.id);
    if (error) throw new Error(`could not undo a site over the limit: ${error.message}`);
    addedIds.delete(t.id);
  }

  const added = [...addedIds.values()];
  if (added.length > 0) {
    // Best effort: the daily reconcile job catches anything this misses.
    await syncMonitoredHosts(sb, owner, added).catch(() => false);
    for (const [id, host] of addedIds) {
      await logAuditEvent(sb, { actorId: owner, ownerId: owner, action: "monitored_target.added", resourceType: "monitored_target", resourceId: id, metadata: { domain: host, via: options.via } });
    }
  }
  return { status: atLimit || over.length > 0 ? "at_limit" : "monitored", added, limit };
}
