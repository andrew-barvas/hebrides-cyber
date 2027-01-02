// What has really happened on the live site, for the owner's launch list: a
// proved site scanned within a day, a plan bought and cancelled, a failed card,
// terms accepted, data exported. Tests show these can work; this shows that they
// did. It reads only, and "not seen yet" never means broken.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { LaunchCheck } from "./exploitReadiness";
import { hostOf } from "./findingLifecycle";
import { NOTICE_RETENTION_DAYS } from "./notices";
import { readAllRows, type ReadAll } from "./pagedRead";
import { countOverdueFiles } from "./reportRetention";
import { graceDate } from "./paymentGrace";
import { isVerificationCurrent } from "./verificationExpiry";

const DAY_MS = 86_400_000;
/** The first full day on which signing up recorded acceptance (hebrides-cyber PR 451). */
const TERMS_RECORDED_FROM = "2026-12-26T00:00:00Z";

type Plan = { id: string; owner: string; status: string; source: string; stripe_subscription_id: string | null; created_at: string };
type Proof = { id: string; owner: string; domain: string; verified_at: string | null; expires_at: string | null };
type Site = { id: string; owner: string; target_url: string };
type Scan = Site & { completed_at: string | null };
type Result = Pick<LaunchCheck, "status" | "detail">;

/** The rows, or an error that makes only the check asking for them say it couldn't look. */
async function rows<T extends { id: string }>(read: Promise<ReadAll<T>>): Promise<T[]> {
  const r = await read;
  if (!r.ok) throw new Error(r.error.message);
  return r.rows;
}
const notSeen = (how: string): Result => ({ status: "todo", detail: `Not seen yet. ${how}` });

async function scannedWithinADay(db: SupabaseClient, plans: Promise<Plan[]>, now: Date): Promise<Result> {
  const [subs, proofs, sites, scans] = await Promise.all([
    plans,
    rows<Proof>(readAllRows(() => db.from("verifications").select("id, owner, domain, verified_at, expires_at").not("verified_at", "is", null))),
    rows<Site>(readAllRows(() => db.from("monitored_targets").select("id, owner, target_url"))),
    rows<Scan>(readAllRows(() => db.from("scans").select("id, owner, target_url, completed_at").eq("status", "completed").not("completed_at", "is", null))),
  ]);
  const key = (owner: string, host: string | null) => `${owner} ${host}`;
  const planFrom = new Map(subs.filter((s) => s.status === "active").map((s) => [s.owner, Date.parse(s.created_at)]));
  const watched = new Set(sites.map((s) => key(s.owner, hostOf(s.target_url))));
  const finished = new Map<string, number[]>();
  for (const s of scans) {
    const k = key(s.owner, hostOf(s.target_url));
    finished.set(k, [...(finished.get(k) ?? []), Date.parse(s.completed_at as string)]);
  }
  let onTime = 0;
  const late: string[] = [];
  for (const p of proofs) {
    const plan = planFrom.get(p.owner);
    const k = key(p.owner, p.domain);
    if (plan === undefined || !watched.has(k) || !isVerificationCurrent(p, now)) continue;
    const from = Math.max(Date.parse(p.verified_at as string), plan);
    const times = finished.get(k) ?? [];
    // Scanned before: this is a site proved again, or one that was on the free scan, not a first scan.
    if (times.some((t) => t < from)) continue;
    if (times.some((t) => t <= from + DAY_MS)) onTime++;
    else if (now.getTime() > from + DAY_MS) late.push(p.domain);
  }
  if (late.length > 0) return { status: "todo", detail: `Not scanned within a day of being proved: ${late.slice(0, 5).join(", ")}${late.length > 5 ? ` and ${late.length - 5} more` : ""}. ${onTime} scanned in time.` };
  return onTime > 0 ? { status: "done", detail: `${onTime} proved and scanned within a day, and none late.` } : notSeen("Prove a new site on an account with a plan, then look again the next day.");
}

async function boughtAndCancelled(plans: Promise<Plan[]>): Promise<Result> {
  const bought = (await plans).filter((s) => s.source === "stripe" && s.stripe_subscription_id);
  const cancelled = bought.filter((s) => s.status === "cancelled").length;
  if (bought.length === 0) return notSeen("Buy a plan with a test account.");
  const words = `${bought.length} bought through Stripe, ${cancelled || "none"} cancelled.`;
  return cancelled > 0 ? { status: "done", detail: `${words} A refund shows only in Stripe, so check that there.` } : { status: "todo", detail: `${words} Cancel the test account's plan, then look again.` };
}

async function graceStarted(db: SupabaseClient): Promise<Result> {
  const notices = await rows<{ id: string; title: string; created_at: string }>(readAllRows(() => db.from("notices").select("id, title, created_at").eq("kind", "billing")));
  const last = notices.filter((n) => n.title.includes("Your plan carries on until")).map((n) => n.created_at).sort().pop();
  return last ? { status: "done", detail: `Last on ${graceDate(last)}. Check that the email arrived too.` } : notSeen(`Try a failed payment in Stripe's test mode. Only the last ${NOTICE_RETENTION_DAYS} days can be seen.`);
}

async function termsRecorded(db: SupabaseClient): Promise<Result> {
  const [people, entries] = await Promise.all([
    rows<{ id: string; terms_version: string | null }>(readAllRows(() => db.from("users").select("id, terms_version").gte("created_at", TERMS_RECORDED_FROM))),
    rows<{ id: string; metadata: { where?: string } | null }>(readAllRows(() => db.from("audit_logs").select("id, metadata").eq("action", "account.terms_accepted"))),
  ]);
  if (people.length === 0) return notSeen("Sign up with a new test account.");
  const without = people.filter((p) => !p.terms_version).length;
  const words = without > 0 ? `${without} of ${people.length} new accounts have no record yet. They are asked when they next sign in.` : `All ${people.length} new accounts have a record.`;
  return entries.some((e) => e.metadata?.where === "sign_up") ? { status: "done", detail: words } : { status: "todo", detail: `${words} None was recorded at sign-up itself.` };
}

async function exported(db: SupabaseClient): Promise<Result> {
  const last = (await rows<{ id: string; created_at: string }>(readAllRows(() => db.from("audit_logs").select("id, created_at").eq("action", "account.data_exported")))).map((e) => e.created_at).sort().pop();
  return last ? { status: "done", detail: `Last on ${graceDate(last)}. Open a file yourself to check what is in it.` } : notSeen("Download your own data from the Account page.");
}

async function oldFilesDeleted(now: Date): Promise<Result> {
  const storage = process.env.AZURE_STORAGE_CONNECTION_STRING;
  if (!storage) return { status: "todo", detail: "Couldn't look: the site's file storage isn't connected." };
  const overdue = await countOverdueFiles(storage, now);
  return overdue > 0 ? { status: "todo", detail: `${overdue} kept past 90 days. Set OT-29, or download any report and look again.` } : { status: "done", detail: "None kept past 90 days." };
}

export async function launchEvidence(db: SupabaseClient, now: Date = new Date()): Promise<LaunchCheck[]> {
  const plans = rows<Plan>(readAllRows(() => db.from("subscriptions").select("id, owner, status, source, stripe_subscription_id, created_at")));
  const look = async (id: string, label: string, read: Promise<Result>): Promise<LaunchCheck> => {
    try {
      return { id, label, ...(await read) };
    } catch (e) {
      console.error(`[launch-evidence] ${id}:`, (e as Error).message);
      return { id, label, status: "unknown", detail: "Couldn't check just now." };
    }
  };
  return Promise.all([
    look("scanned", "A proved site on a plan is scanned within a day (L-03)", scannedWithinADay(db, plans, now)),
    look("bought", "A plan is bought and cancelled (L-05)", boughtAndCancelled(plans)),
    look("grace", "A failed card starts the days of grace (L-06)", graceStarted(db)),
    look("terms", "Signing up records that the terms were accepted (L-09)", termsRecorded(db)),
    look("export", "A customer downloads their data (L-11)", exported(db)),
    look("files", "Old report PDFs and screenshots are deleted after 90 days (OT-29)", oldFilesDeleted(now)),
  ]);
}
