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
import { sitesAllowed } from "./entitlements";
import { chunk, readAllRows } from "./pagedRead";
import { sendPlainEmail } from "./plainEmail";
import { isSubscriptionPlan } from "./planAccess";
import { recordNotice } from "./notices";

type Site = { id: string; owner: string; target_url: string; created_at: string; paused_at: string | null; pause_told_at: string | null };
const COLUMNS = "id, owner, target_url, created_at, paused_at, pause_told_at";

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

/** Pauses or resumes, and records it. A customer who pauses a site themselves needs no email about it. The sites it changed: another run may have got there first. */
async function setPaused(db: SupabaseClient, owner: string, sites: readonly Site[], pausedAt: string | null, actorId: string | null): Promise<Site[]> {
  if (sites.length === 0) return [];
  const update = db.from("monitored_targets").update({ paused_at: pausedAt, pause_told_at: pausedAt && actorId ? pausedAt : null }).eq("owner", owner).in("id", sites.map((s) => s.id));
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
  const subs = await readAllRows<{ id: string; owner: string; plan: string | null; source?: string | null }>(() => db.from("subscriptions").select("id, owner, plan, source").eq("status", "active"));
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

  for (const { owner, plan, source } of subs.rows) {
    if (!isSubscriptionPlan(plan)) continue;
    const places = sitesAllowed(plan, source);
    const all = (sites.get(owner) ?? []).sort(oldestFirst);
    const running = all.filter((s) => !s.paused_at);
    const paused = all.filter((s) => s.paused_at);
    try {
      const pausing = await setPaused(db, owner, running.slice(places), now.toISOString(), null);
      const resuming = await setPaused(db, owner, paused.slice(0, Math.max(0, places - running.length)), null, null);
      out.paused += pausing.length;
      out.resumed += resuming.length;
      const untold = [...pausing, ...paused.filter((s) => !s.pause_told_at && !resuming.includes(s))];
      if (untold.length === 0) continue;
      const stillRunning = [...running.filter((s) => !pausing.includes(s)), ...resuming].sort(oldestFirst);
      if (!(await tellPaused(db, owner, { places, running: stillRunning, paused: all.filter((s) => !stillRunning.includes(s)), untold }, now))) out.errors.push("a customer wasn't emailed about their paused sites, so the next run tries again");
    } catch (err) {
      out.errors.push(`an account's sites could not be paused or resumed: ${(err as Error).message}`);
    }
  }
  return out;
}

/** One email about every paused site. False when it wasn't sent; the next run sends it instead. */
async function tellPaused(db: SupabaseClient, owner: string, s: { places: number; running: readonly Site[]; paused: readonly Site[]; untold: readonly Site[] }, now: Date): Promise<boolean> {
  const { data: user, error } = await db.from("users").select("email").eq("id", owner).maybeSingle();
  if (error) throw new Error(error.message);
  const email = (user as { email: string | null } | null)?.email;
  if (!email) return false;
  // Marked before the email, so two runs can't both send it; unmarked if it doesn't go.
  const mark = (at: string | null, ids: string[]) => {
    const update = db.from("monitored_targets").update({ pause_told_at: at }).eq("owner", owner).in("id", ids);
    return (at ? update.is("pause_told_at", null) : update).select("id");
  };
  const marked = await mark(now.toISOString(), s.untold.map((u) => u.id));
  if (marked.error) throw new Error(marked.error.message);
  const ids = ((marked.data ?? []) as Array<{ id: string }>).map((r) => r.id);
  if (ids.length === 0) return true;
  if (await sendPausedEmail(email, s)) {
    await recordNotice(db, { owner, kind: "billing", title: s.paused.length === 1 ? "One of your sites is paused" : `${s.paused.length} of your sites are paused`, path: "/dashboard/scans" });
    return true;
  }
  const undone = await mark(null, ids);
  if (undone.error) throw new Error(`a customer is marked as told about paused sites when they weren't: ${undone.error.message}`);
  return false;
}

function sendPausedEmail(email: string, { places, running, paused }: { places: number; running: readonly Site[]; paused: readonly Site[] }): Promise<boolean> {
  const site = (process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk").replace(/\/$/, "");
  const list = (sites: readonly Site[]) => sites.map((s) => `- ${hostOf(s.target_url)}`).join("\n");
  return sendPlainEmail(
    email,
    paused.length === 1 ? "One of your sites is paused" : `${paused.length} of your sites are paused`,
    `Hi,

Your plan covers ${places} site${places === 1 ? "" : "s"}, and you have ${running.length + paused.length}. We're still scanning:

${list(running)}

Scheduled scans of these are paused:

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
  const { data: sub, error } = await db.from("subscriptions").select("plan, status, source").eq("owner", owner).maybeSingle();
  if (error) throw new Error(`could not read the subscription: ${error.message}`);
  if (!sub || sub.status !== "active" || !isSubscriptionPlan(sub.plan)) return { status: "no_plan" };
  const read = await readAllRows<Site>(() => db.from("monitored_targets").select(COLUMNS).eq("owner", owner));
  if (!read.ok) throw new Error(`could not read the monitored sites: ${read.error.message}`);
  const chosen = new Set(keep);
  if (read.rows.filter((s) => chosen.has(s.id)).length !== chosen.size) return { status: "not_found" };
  // Fewer would only be topped up again within the hour.
  const places = Math.min(sitesAllowed(sub.plan, sub.source), read.rows.length);
  if (chosen.size !== places) return { status: "wrong_number", places };
  // Pause first, so there are never more running than the plan covers.
  await setPaused(db, owner, read.rows.filter((s) => !chosen.has(s.id)), now.toISOString(), owner);
  await setPaused(db, owner, read.rows.filter((s) => chosen.has(s.id)), null, owner);
  return { status: "ok" };
}
