// Tells an account when a threat's fix deadline is close or has passed, and when
// an accepted risk is about to run out (migration 197). Run by
// src/scripts/run-threat-watch.ts after the exposure alerts, under their lease.
//
//   - One message per account and run, however many assets it covers.
//   - Each date is told once per stage. A date that moves is told again.
//   - A deadline missed longer ago than MISSED_FOR_DAYS is old news: the board
//     shows it, and switching this on doesn't send a backlog.
//   - The account owner, whoever each fix is given to, and the team's admins once
//     one is missed. Channels follow the account's own settings for that kind.
//   - A send that fails on every channel is tried again by the next run. One that
//     reached anybody isn't, so nobody hears it twice.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { loadEligibleOwners, type OwnerContext } from "../emergingThreatAlerts";
import { escapeHtml } from "../email";
import { recordNotice } from "../notices";
import { chunk, readAllRows } from "../pagedRead";
import { peopleChannels, routeFor, verdictRank } from "./alertRouting";
import { accessFor, emailsOf, loadOwnerSettings, loadThreatMeta, onAccount, realDeps, recipientIds, releaseLease, selectIn, settingsFor, takeLease, threatPath, type AlertDeps, type OwnerSettings, type ThreatMeta } from "./alerts";
import { readThreatSwitches, threatWatchEnabled } from "./config";
import type { Verdict } from "./reasons";
import { DEADLINE_STATUSES } from "./transitions";

const DAY_MS = 86_400_000;
export const DUE_SOON_DAYS = 3;
export const ACCEPTANCE_SOON_DAYS = 7;
export const MISSED_FOR_DAYS = 7;
const LINES = 20;

export type Stage = "overdue" | "due_soon" | "acceptance_ending";
const COLUMN: Record<Stage, "overdue_told_for" | "due_soon_told_for" | "acceptance_told_for"> = { overdue: "overdue_told_for", due_soon: "due_soon_told_for", acceptance_ending: "acceptance_told_for" };

type Row = {
  id: string;
  owner: string;
  threat_id: string;
  asset_id: string;
  verdict: Verdict;
  status: string | null;
  assignee: string | null;
  due_at: string | null;
  accepted_until: string | null;
  due_soon_told_for: string | null;
  overdue_told_for: string | null;
  acceptance_told_for: string | null;
};
const COLUMNS = "id, owner, threat_id, asset_id, verdict, status, assignee, due_at, accepted_until, due_soon_told_for, overdue_told_for, acceptance_told_for";

export type DeadlineItem = { exposureId: string; stage: Stage; /** The date it is about. */ date: string; threat: ThreatMeta; asset: string; assignee: string | null; verdict: Verdict };
export type DeadlineSummary = { skipped: string | null; due: number; messagesSent: number; accountsTold: number; errors: string[] };

/** What a row is due to be told now, or null. Pure. */
export function stageOf(row: Pick<Row, "status" | "due_at" | "accepted_until" | "due_soon_told_for" | "overdue_told_for" | "acceptance_told_for">, now: Date): { stage: Stage; date: string } | null {
  const t = now.getTime();
  const same = (told: string | null, date: string) => told !== null && Date.parse(told) === Date.parse(date);
  if (row.status === "risk_accepted") {
    const until = row.accepted_until;
    const at = until ? Date.parse(until) : NaN;
    return until && at > t && at <= t + ACCEPTANCE_SOON_DAYS * DAY_MS && !same(row.acceptance_told_for, until) ? { stage: "acceptance_ending", date: until } : null;
  }
  if (!row.due_at || !(DEADLINE_STATUSES as readonly (string | null)[]).includes(row.status)) return null;
  const due = Date.parse(row.due_at);
  if (due <= t) return due > t - MISSED_FOR_DAYS * DAY_MS && !same(row.overdue_told_for, row.due_at) ? { stage: "overdue", date: row.due_at } : null;
  return due <= t + DUE_SOON_DAYS * DAY_MS && !same(row.due_soon_told_for, row.due_at) ? { stage: "due_soon", date: row.due_at } : null;
}

const dayFormat = new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "Europe/London" });
const day = (iso: string) => dayFormat.format(new Date(iso));
const assets = (n: number) => (n === 1 ? "1 asset" : `${n} assets`);
const ORDER: readonly Stage[] = ["overdue", "due_soon", "acceptance_ending"];
const HEADINGS: Record<Stage, string> = { overdue: "Past the fix deadline", due_soon: "Fix deadline coming up", acceptance_ending: "Accepted risk about to end" };

/** Led by the most serious stage in it. */
export function deadlineTitle(items: readonly DeadlineItem[]): string {
  const stage = ORDER.find((s) => items.some((i) => i.stage === s))!;
  return `${HEADINGS[stage]}: ${assets(items.filter((i) => i.stage === stage).length)}`;
}

function line(i: DeadlineItem): string {
  const what = `${i.threat.name} on ${i.asset}`;
  if (i.stage === "overdue") return `${what}: was due by ${day(i.date)} and isn't confirmed fixed.`;
  if (i.stage === "due_soon") return `${what}: fix it by ${day(i.date)}.`;
  return `${what}: accepted until ${day(i.date)}. After that it's open again, with its original deadline.`;
}

export function deadlineLines(items: readonly DeadlineItem[]): string[] {
  const sorted = [...items].sort((a, b) => ORDER.indexOf(a.stage) - ORDER.indexOf(b.stage) || a.date.localeCompare(b.date));
  const lines = sorted.slice(0, LINES).map(line);
  if (sorted.length > LINES) lines.push(`…and ${sorted.length - LINES} more on the Threat Watch page.`);
  return lines;
}

/** One threat: its page. More: the board. */
const pathFor = (items: readonly DeadlineItem[], owner: string) => (new Set(items.map((i) => i.threat.slug)).size === 1 ? threatPath(items[0].threat.slug, owner) : onAccount("/dashboard/threats/exposures", owner));

export function deadlineEmail(items: readonly DeadlineItem[], siteUrl: string, owner: string): { subject: string; html: string } {
  const waiting = items.some((i) => i.stage !== "acceptance_ending") ? "<p>If you've already applied the fix, ask for a check. We only mark it fixed once we've seen it.</p>" : "";
  const html =
    `<ul>${deadlineLines(items).map((l) => `<li>${escapeHtml(l)}</li>`).join("")}</ul>${waiting}` +
    `<p><a href="${escapeHtml(`${siteUrl}${pathFor(items, owner)}`)}">Open Threat Watch</a></p>` +
    `<p style="color:#666;font-size:12px">You get this because Threat Watch alerts are on for your account. Change where they go under Integrations, Threat Watch alerts.</p>`;
  return { subject: deadlineTitle(items), html };
}

async function readDue(supabase: SupabaseClient, now: Date): Promise<Row[]> {
  const at = (days: number) => new Date(now.getTime() + days * DAY_MS).toISOString();
  const [deadlines, acceptances] = await Promise.all([
    readAllRows<Row>(() => supabase.from("threat_exposures").select(COLUMNS).in("status", [...DEADLINE_STATUSES]).gte("due_at", at(-MISSED_FOR_DAYS)).lte("due_at", at(DUE_SOON_DAYS))),
    readAllRows<Row>(() => supabase.from("threat_exposures").select(COLUMNS).eq("status", "risk_accepted").gte("accepted_until", now.toISOString()).lte("accepted_until", at(ACCEPTANCE_SOON_DAYS))),
  ]);
  for (const got of [deadlines, acceptances]) if (!got.ok) throw Object.assign(new Error(got.error.message), { code: got.error.code });
  return [...(deadlines.ok ? deadlines.rows : []), ...(acceptances.ok ? acceptances.rows : [])];
}

async function tell(supabase: SupabaseClient, owner: OwnerContext, s: OwnerSettings, items: DeadlineItem[], deps: AlertDeps, siteUrl: string): Promise<{ told: DeadlineItem[]; messages: number; channels: string[]; errors: string[] }> {
  const access = accessFor(owner);
  const missed = items.some((i) => i.stage === "overdue");
  const assignees = items.map((i) => i.assignee).filter((a): a is string => a !== null);
  // Only people still on the team, whoever a fix was once given to.
  const people = await recipientIds(supabase, owner.ownerId, missed && access.escalation, [...assignees, ...(access.chat ? s.extraRecipients : [])]);
  const emails = await emailsOf(supabase, people);
  const configured = { email: emails.length > 0, slack: Boolean(owner.slackWebhookUrl), teams: Boolean(owner.teamsWebhookUrl), webhooks: true, siem: true };
  const channelsOf = new Map(items.map((i) => [i, peopleChannels(routeFor(verdictRank(i.verdict) ?? 2, i.threat), s.routing, access, configured)]));
  // Switched off for that kind, or nowhere to send: settled now, so switching it on later doesn't send old news.
  const told = new Set(items.filter((i) => channelsOf.get(i)!.length === 0));
  const out = { messages: 0, channels: [] as string[], errors: [] as string[] };
  for (const channel of ["email", "slack", "teams"] as const) {
    const these = items.filter((i) => channelsOf.get(i)!.includes(channel));
    if (these.length === 0) continue;
    try {
      if (channel === "email") {
        const r = await deps.sendEmail({ to: emails, ...deadlineEmail(these, siteUrl, owner.ownerId) });
        if (!r.ok) throw new Error(r.error ?? "the email provider refused it");
      } else if (channel === "slack") await deps.sendSlack(owner.slackWebhookUrl!, deadlineTitle(these), deadlineLines(these), `${siteUrl}${pathFor(these, owner.ownerId)}`);
      else await deps.sendTeams(owner.teamsWebhookUrl!, deadlineTitle(these), deadlineLines(these), `${siteUrl}${pathFor(these, owner.ownerId)}`);
      out.messages++;
      out.channels.push(channel);
      for (const i of these) told.add(i);
    } catch (err) {
      out.errors.push(`${channel}: ${(err as Error).message}`.slice(0, 300));
    }
  }
  const reached = items.filter((i) => told.has(i) && channelsOf.get(i)!.length > 0);
  if (reached.length > 0) await recordNotice(supabase, { owner: owner.ownerId, people, kind: "threat-deadline", title: deadlineTitle(reached), path: pathFor(reached, owner.ownerId) });
  return { told: [...told], ...out };
}

/** Marks these as told, or as not told. Rows that share a stage and a date go together. Answers what went wrong, or null. */
async function mark(supabase: SupabaseClient, items: readonly DeadlineItem[], told: boolean): Promise<string | null> {
  const groups = new Map<string, DeadlineItem[]>();
  for (const i of items) groups.set(`${i.stage}|${i.date}`, [...(groups.get(`${i.stage}|${i.date}`) ?? []), i]);
  for (const group of groups.values()) {
    for (const ids of chunk(group.map((i) => i.exposureId))) {
      const { error } = await supabase.from("threat_exposures").update({ [COLUMN[group[0].stage]]: told ? group[0].date : null }).in("id", ids);
      if (error) return error.message;
    }
  }
  return null;
}

export async function runDeadlineReminders(supabase: SupabaseClient, opts: { now?: Date; siteUrl?: string; deps?: Partial<AlertDeps> } = {}): Promise<DeadlineSummary> {
  const now = opts.now ?? new Date();
  const deps: AlertDeps = { ...realDeps, ...(opts.deps ?? {}) };
  const siteUrl = opts.siteUrl ?? process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  const out: DeadlineSummary = { skipped: null, due: 0, messagesSent: 0, accountsTold: 0, errors: [] };
  if (!threatWatchEnabled()) return { ...out, skipped: "THREAT_WATCH_ENABLED is not true" };
  const off = await readThreatSwitches(supabase);
  if (off === null) return { ...out, skipped: "could not read the kill switches", errors: ["Could not read tool_kill_switches; not sending deadline messages."] };
  if (off.has("threat_watch.alerts")) return { ...out, skipped: "the threat_watch.alerts switch is off" };

  // Shared with the exposure alerts, so two overlapping workflows can't both send.
  const lease = await takeLease(supabase, now);
  if (lease !== true) return { ...out, skipped: lease === false ? "another alert run is in progress" : lease, errors: lease === false ? [] : [lease] };
  try {
    // Read under the lease: what another run has just told is already marked.
    const rows = (await readDue(supabase, now)).flatMap((row) => {
      const s = stageOf(row, now);
      return s ? [{ row, ...s }] : [];
    });
    if (rows.length === 0) return out;
    const owners = new Map((await loadEligibleOwners(supabase)).map((o) => [o.ownerId, o]));
    const mine = rows.filter((r) => owners.has(r.row.owner));
    out.due = mine.length;
    if (mine.length === 0) return out;
    const threats = await loadThreatMeta(supabase, mine.map((r) => r.row.threat_id));
    const labels = new Map((await selectIn<{ id: string; label: string }>(supabase, "threat_assets", "id, label", "id", mine.map((r) => r.row.asset_id))).map((a) => [a.id, a.label]));
    const settings = await loadOwnerSettings(supabase, [...new Set(mine.map((r) => r.row.owner))]);
    const byOwner = new Map<string, DeadlineItem[]>();
    for (const { row, stage, date } of mine) {
      const threat = threats.get(row.threat_id);
      if (!threat) continue;
      byOwner.set(row.owner, [...(byOwner.get(row.owner) ?? []), { exposureId: row.id, stage, date, threat, asset: labels.get(row.asset_id) ?? "one of your assets", assignee: row.assignee, verdict: row.verdict }]);
    }
    for (const [ownerId, items] of byOwner) {
      try {
        // Marked first: if a mark can't be written, a message sent before it would go out again on every run.
        const unmarked = await mark(supabase, items, true);
        if (unmarked) {
          await mark(supabase, items, false);
          out.errors.push(`${ownerId}: not sent, because it could not be recorded: ${unmarked}`);
          continue;
        }
        const sent = await tell(supabase, owners.get(ownerId)!, settingsFor(settings, ownerId), items, deps, siteUrl).catch((e: Error) => ({ told: [] as DeadlineItem[], messages: 0, channels: [] as string[], errors: [e.message] }));
        out.messagesSent += sent.messages;
        if (sent.messages > 0) out.accountsTold++;
        if (sent.errors.length > 0) out.errors.push(`${ownerId}: ${sent.errors.join("; ")}`);
        // Whatever reached nobody is for the next run.
        const again = await mark(supabase, items.filter((i) => !sent.told.includes(i)), false);
        if (again) out.errors.push(`${ownerId}: could not put these back to try again: ${again}`);
        if (sent.messages > 0) {
          await deps.audit(supabase, {
            actorId: null, ownerId, action: "threat_deadline.told", resourceType: "account", resourceId: ownerId,
            metadata: { source: "threat-watch-alerts", exposure_ids: items.map((i) => i.exposureId), stages: [...new Set(items.map((i) => i.stage))], channels: sent.channels },
          });
        }
      } catch (err) {
        // Left as it is: the next run tries again.
        out.errors.push(`${ownerId}: ${(err as Error).message}`);
      }
    }
  } catch (err) {
    if (isMissingSchemaError(err as { code?: string; message: string })) return { ...out, skipped: "migration 197 is not applied" };
    out.errors.push(`Could not send deadline messages: ${(err as Error).message}`);
  } finally {
    await releaseLease(supabase);
  }
  return out;
}
