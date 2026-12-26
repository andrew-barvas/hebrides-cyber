// What happens to an account's sites when its plan gets smaller (migration 145).
// Nothing is deleted: the sites the plan doesn't cover are paused, and start
// again when it has room. The customer can swap which ones run.
//
// The scan scheduler applies this every hour before it queues anything
// (enqueue-scheduled-scans.ts). Paused means left out of scheduled scans and
// the discovery sweep. Reports, findings and settings stay as they are.
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "./audit";
import { isMissingSchemaError } from "./dbErrors";
import { ENTITLEMENTS } from "./entitlements";
import { chunk, readAllRows } from "./pagedRead";
import { sendPlainEmail } from "./plainEmail";
import { isSubscriptionPlan } from "./planAccess";

type Site = { id: string; owner: string; target_url: string; created_at: string; paused_at: string | null };
const COLUMNS = "id, owner, target_url, created_at, paused_at";

/** These accounts' sites that aren't paused, with `columns` (which must include id). Throws when they couldn't be read. */
export async function readRunningSites<T extends { id: string }>(db: SupabaseClient, owners: readonly string[], columns: string): Promise<T[]> {
  const out: T[] = [];
  for (const some of chunk([...new Set(owners)])) {
    const read = (cols: string) => readAllRows<T & { paused_at?: string | null }>(() => db.from("monitored_targets").select(cols).in("owner", some));
    let rows = await read(`${columns}, paused_at`);
    // Before migration 145 no site can be paused.
    if (!rows.ok && isMissingSchemaError(rows.error)) rows = await read(columns);
    if (!rows.ok) throw new Error(rows.error.message);
    for (const row of rows.rows) if (!row.paused_at) out.push(row);
  }
  return out;
}

const oldestFirst = (a: Site, b: Site) => a.created_at.localeCompare(b.created_at) || a.id.localeCompare(b.id);
const hostOf = (url: string) => (URL.canParse(url) ? new URL(url).hostname : url);

/** Pauses or resumes, and records it. The sites it changed: another run may have got there first. */
async function setPaused(db: SupabaseClient, owner: string, sites: readonly Site[], pausedAt: string | null, actorId: string | null): Promise<Site[]> {
  if (sites.length === 0) return [];
  const update = db.from("monitored_targets").update({ paused_at: pausedAt }).eq("owner", owner).in("id", sites.map((s) => s.id));
  const { data, error } = await (pausedAt ? update.is("paused_at", null) : update.not("paused_at", "is", null)).select("id");
  if (error) throw new Error(error.message);
  const ids = new Set(((data ?? []) as Array<{ id: string }>).map((r) => r.id));
  const changed = sites.filter((s) => ids.has(s.id));
  for (const s of changed) {
    await logAuditEvent(db, { actorId, ownerId: owner, action: pausedAt ? "monitored_target.paused" : "monitored_target.resumed", resourceType: "monitored_target", resourceId: s.id, metadata: { domain: hostOf(s.target_url) } });
  }
  return changed;
}

/**
 * Brings every running plan's sites in line with what it covers, and emails each
 * customer whose sites were paused. Errors name no customer: the job's log is
 * public. A plan that has ended is left alone, since none of its sites are scanned.
 */
export async function applySiteLimits(db: SupabaseClient, now: Date = new Date()): Promise<{ paused: number; resumed: number; errors: string[] }> {
  const out = { paused: 0, resumed: 0, errors: [] as string[] };
  const subs = await readAllRows<{ id: string; owner: string; plan: string | null }>(() => db.from("subscriptions").select("id, owner, plan").eq("status", "active"));
  if (!subs.ok) throw new Error(`could not read the plans: ${subs.error.message}`);
  const sites = new Map<string, Site[]>();
  for (const owners of chunk(subs.rows.map((s) => s.owner))) {
    const read = await readAllRows<Site>(() => db.from("monitored_targets").select(COLUMNS).in("owner", owners));
    if (!read.ok) {
      if (isMissingSchemaError(read.error)) return out;
      throw new Error(`could not read the monitored sites: ${read.error.message}`);
    }
    for (const row of read.rows) sites.set(row.owner, [...(sites.get(row.owner) ?? []), row]);
  }

  for (const { owner, plan } of subs.rows) {
    if (!isSubscriptionPlan(plan)) continue;
    const places = ENTITLEMENTS[plan].monitoredSites;
    const all = (sites.get(owner) ?? []).sort(oldestFirst);
    const running = all.filter((s) => !s.paused_at);
    try {
      if (running.length > places) {
        const paused = await setPaused(db, owner, running.slice(places), now.toISOString(), null);
        out.paused += paused.length;
        if (paused.length > 0 && !(await tellPaused(db, owner, running.slice(0, places), paused))) out.errors.push("a customer wasn't emailed about their paused sites");
      } else if (running.length < places) {
        out.resumed += (await setPaused(db, owner, all.filter((s) => s.paused_at).slice(0, places - running.length), null, null)).length;
      }
    } catch (err) {
      out.errors.push(`an account's sites could not be paused or resumed: ${(err as Error).message}`);
    }
  }
  return out;
}

async function tellPaused(db: SupabaseClient, owner: string, running: readonly Site[], paused: readonly Site[]): Promise<boolean> {
  const { data, error } = await db.from("users").select("email").eq("id", owner).maybeSingle();
  if (error) console.error("[site-limits] could not read a customer's address:", error.message);
  const email = (data as { email: string | null } | null)?.email;
  if (!email) return false;
  const site = (process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk").replace(/\/$/, "");
  const list = (sites: readonly Site[]) => sites.map((s) => `- ${hostOf(s.target_url)}`).join("\n");
  return sendPlainEmail(
    email,
    paused.length === 1 ? "One of your sites has been paused" : `${paused.length} of your sites have been paused`,
    `Hi,

Your plan now covers ${running.length} site${running.length === 1 ? "" : "s"}, and you have ${running.length + paused.length}. We've kept scanning the ones you added first:

${list(running)}

Scheduled scans of these have paused:

${list(paused)}

Nothing has been deleted. Their reports, findings and settings are all still there, and they start again if your plan has room.

To choose different sites, open Assets: ${site}/dashboard/assets

If something looks wrong, get in touch: ${site}/contact

— Andrew & the Hebrides Cyber team`,
  );
}

export type ChooseResult = { status: "ok" } | { status: "no_plan" } | { status: "not_found" } | { status: "wrong_number"; places: number };

/** Runs exactly these sites and pauses the rest. Throws when a read or write failed. */
export async function chooseMonitoredSites(db: SupabaseClient, owner: string, keep: readonly string[], now: Date = new Date()): Promise<ChooseResult> {
  const { data: sub, error } = await db.from("subscriptions").select("plan, status").eq("owner", owner).maybeSingle();
  if (error) throw new Error(`could not read the subscription: ${error.message}`);
  if (!sub || sub.status !== "active" || !isSubscriptionPlan(sub.plan)) return { status: "no_plan" };
  const read = await readAllRows<Site>(() => db.from("monitored_targets").select(COLUMNS).eq("owner", owner));
  if (!read.ok) throw new Error(`could not read the monitored sites: ${read.error.message}`);
  const chosen = new Set(keep);
  if (read.rows.filter((s) => chosen.has(s.id)).length !== chosen.size) return { status: "not_found" };
  // Fewer would only be topped up again within the hour.
  const places = Math.min(ENTITLEMENTS[sub.plan].monitoredSites, read.rows.length);
  if (chosen.size !== places) return { status: "wrong_number", places };
  // Pause first, so there are never more running than the plan covers.
  await setPaused(db, owner, read.rows.filter((s) => !chosen.has(s.id)), now.toISOString(), owner);
  await setPaused(db, owner, read.rows.filter((s) => chosen.has(s.id)), null, owner);
  return { status: "ok" };
}
