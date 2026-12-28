// The scheduled phishing job (src/scripts/run-phishing-jobs.ts). Server only.
//
// Does nothing at all unless live sending is available: PHISHING_ENABLED and
// a simulation domain (config.ts), plus PHISHING_TOKEN_SECRET. Then, in order:
//   1. starts scheduled campaigns whose window has opened;
//   2. sends the recipients now due, in capped batches, each through
//      decideSend (sender.ts), from a simulation domain only;
//   3. closes campaigns whose window has ended and stores their summary;
//   4. applies the customer's training rules to each closed campaign;
//   5. sends training reminders and escalations.
import type { SupabaseClient } from "@supabase/supabase-js";
import { sendEmail, type SendEmailInput, type SendEmailResult } from "../email";
import { chunk, readAllRows, type ReadAll } from "../pagedRead";
import { saveForSure } from "../saveForSure";
import { AUTHORIZATION_COLUMNS, CAMPAIGN_COLUMNS, type AuthorizationRow, type CampaignRow } from "./campaignStore";
import { liveSendingAvailable, type PhishingConfig } from "./config";
import { lessonUrl, signAssignmentToken, signRecipientToken, trainingUrl } from "./links";
import { renderSimulation } from "./render";
import { summariseCampaign, type EventRow, type RecipientRow } from "./results";
import { buildFromAddress, decideSend, pickSimulationDomain, REFUSAL_MESSAGES } from "./sender";
import { companyNameOf, TEMPLATE_COLUMNS, type TemplateRow } from "./templateStore";
import { dueRecipients, MAX_SENDS_PER_RUN } from "./tracking";
import { evaluateTrainingRules, type RecipientOutcome, type TrainingRule } from "./trainingRules";
import { nextTrainingAction } from "./trainingSchedule";
import { ASSIGNMENT_COLUMNS, assignmentEmail, createAssignments, escalationEmail, type AssignmentRow } from "./trainingStore";

type Send = (i: SendEmailInput) => Promise<SendEmailResult>;
type Audit = (action: string, resourceType: string, resourceId: string, metadata: Record<string, unknown>) => Promise<void>;

export type JobReport = {
  skipped: string | null;
  started: number;
  sent: number;
  failed: number;
  skippedRecipients: number;
  finished: number;
  assigned: number;
  reminded: number;
  escalated: number;
  errors: string[];
};

const RULE_COLUMNS = "id, owner, trigger, course_id, required, due_days, reminder_days, skip_if_reported, escalate_to_name, escalate_to_email, enabled";

/** The rows of a read that worked. Throws otherwise: no rows because a read failed must never pass for "nobody clicked". */
function rowsOf<T>(read: ReadAll<T> | { data: unknown; error: { message: string } | null }): T[] {
  if ("error" in read && read.error) throw new Error(read.error.message);
  return ("rows" in read ? read.rows : "data" in read ? (read.data ?? []) : []) as T[];
}

export async function runPhishingJobs(sb: SupabaseClient, config: PhishingConfig, opts: { now?: Date; send?: Send; audit?: Audit } = {}): Promise<JobReport> {
  const now = opts.now ?? new Date();
  const send = opts.send ?? sendEmail;
  const audit: Audit = opts.audit ?? (async () => {});
  const report: JobReport = { skipped: null, started: 0, sent: 0, failed: 0, skippedRecipients: 0, finished: 0, assigned: 0, reminded: 0, escalated: 0, errors: [] };
  if (!liveSendingAvailable(config)) return { ...report, skipped: "Live sending is off (PHISHING_ENABLED and PHISHING_SIMULATION_DOMAINS)." };
  if (!config.tokenSecret) return { ...report, skipped: "PHISHING_TOKEN_SECRET is not set." };
  const secret = config.tokenSecret;
  const iso = now.toISOString();

  // 1. Start campaigns whose window has opened.
  const { data: starting, error: sErr } = await sb.from("phishing_campaigns").update({ status: "sending", updated_at: iso }).eq("status", "scheduled").lte("window_start", iso).select("id");
  if (sErr) report.errors.push(`start: ${sErr.message}`);
  report.started = starting?.length ?? 0;

  // 2. Send what's due.
  const { data: sending, error: cErr } = await sb.from("phishing_campaigns").select(CAMPAIGN_COLUMNS).eq("status", "sending").order("window_start", { ascending: true }).limit(20);
  if (cErr) report.errors.push(`campaigns: ${cErr.message}`);
  let budget = MAX_SENDS_PER_RUN;
  for (const campaign of (sending ?? []) as CampaignRow[]) {
    if (budget <= 0) break;
    const [{ data: tpl, error: tErr }, { data: auth, error: aErr }, { data: pending, error: pErr }] = await Promise.all([
      sb.from("phishing_templates").select(TEMPLATE_COLUMNS).eq("id", campaign.template_id).maybeSingle(),
      sb.from("phishing_authorizations").select(AUTHORIZATION_COLUMNS).eq("id", campaign.authorization_id).maybeSingle(),
      sb.from("phishing_recipients").select("id, email, first_name, last_name, department, send_after, delivery_status").eq("campaign_id", campaign.id).eq("delivery_status", "pending").lte("send_after", iso).order("send_after", { ascending: true }).limit(budget),
    ]);
    // An unread authorisation is not a lapsed one, which would pause the campaign.
    const readError = pErr ?? tErr ?? aErr;
    if (readError) {
      report.errors.push(`campaign ${campaign.id}: ${readError.message}`);
      continue;
    }
    const template = tpl as TemplateRow | null;
    const authorization = auth as AuthorizationRow | null;
    const domain = pickSimulationDomain(config.simulationDomains, campaign.id);
    if (!template || !domain) continue;
    const companyName = await companyNameOf(sb, campaign.owner);
    type Pending = { id: string; email: string; first_name: string | null; last_name: string | null; department: string | null; send_after: string | null; delivery_status: string };
    for (const r of dueRecipients((pending ?? []) as Pending[], now, budget)) {
      const decision = decideSend({ mode: "live", to: r.email, config, authorization, templateStatus: template.status, campaign, now });
      if (!decision.ok) {
        if (decision.reason === "recipient_outside_authorization" || decision.reason === "invalid_recipient") {
          await sb.from("phishing_recipients").update({ delivery_status: "skipped", delivery_error: REFUSAL_MESSAGES[decision.reason] }).eq("id", r.id);
          report.skippedRecipients++;
          continue;
        }
        // Campaign-level refusal (authorisation lapsed, template retired): stop it.
        await sb.from("phishing_campaigns").update({ status: "paused", updated_at: iso }).eq("id", campaign.id);
        await audit("phishing_campaign.paused", "phishing_campaign", campaign.id, { reason: decision.reason, by: "job" });
        report.errors.push(`campaign ${campaign.id} paused: ${decision.reason}`);
        break;
      }
      budget--;
      const link = lessonUrl(config.landingBaseUrl, signRecipientToken(secret, r.id));
      const email = renderSimulation(template, { firstName: r.first_name, lastName: r.last_name, department: r.department, companyName, date: now, link });
      const result = await send({ to: decision.to, subject: email.subject, html: email.html, from: buildFromAddress(template.sender_name, template.sender_local_part, domain, config.simulationDomains) });
      if (result.ok) report.sent++;
      else report.failed++;
      try {
        await saveForSure("a sent email", () =>
          sb
            .from("phishing_recipients")
            .update(result.ok ? { delivery_status: "sent", sent_at: iso, delivery_error: null } : { delivery_status: "failed", delivery_error: (result.error ?? "send failed").slice(0, 500) })
            .eq("id", r.id)
        );
      } catch (err) {
        // Still "pending", so the next run emails this person again. Stop here rather than do that to everyone.
        report.errors.push(`campaign ${campaign.id}: ${(err as Error).message}`);
        break;
      }
    }
  }

  // 3. Close campaigns whose window has ended.
  const { data: ending, error: eErr } = await sb.from("phishing_campaigns").select(CAMPAIGN_COLUMNS).in("status", ["sending", "scheduled"]).lt("window_end", iso).limit(50);
  if (eErr) report.errors.push(`campaigns to finish: ${eErr.message}`);
  for (const campaign of (ending ?? []) as CampaignRow[]) {
    await sb.from("phishing_recipients").update({ delivery_status: "skipped", delivery_error: "The sending window closed first." }).eq("campaign_id", campaign.id).eq("delivery_status", "pending");
    const [rec, ev] = await Promise.all([
      readAllRows<RecipientRow>(() => sb.from("phishing_recipients").select("id, department, delivery_status").eq("campaign_id", campaign.id)),
      readAllRows<EventRow & { id: string }>(() => sb.from("phishing_events").select("id, recipient_id, type").eq("campaign_id", campaign.id)),
    ]);
    // Left open, so the next run stores the real figures.
    let summary: ReturnType<typeof summariseCampaign>;
    try {
      summary = summariseCampaign(rowsOf(rec), rowsOf(ev));
    } catch (err) {
      report.errors.push(`finish ${campaign.id}: ${(err as Error).message}`);
      continue;
    }
    const { error } = await sb.from("phishing_campaigns").update({ status: "done", completed_at: iso, updated_at: iso, summary }).eq("id", campaign.id);
    if (error) report.errors.push(`finish ${campaign.id}: ${error.message}`);
    else report.finished++;
  }

  // 4. Training rules for finished campaigns.
  const { data: toEvaluate, error: vErr } = await sb.from("phishing_campaigns").select(CAMPAIGN_COLUMNS).eq("status", "done").is("training_evaluated_at", null).limit(20);
  if (vErr) report.errors.push(`campaigns to assign training for: ${vErr.message}`);
  for (const campaign of (toEvaluate ?? []) as CampaignRow[]) {
    try {
      report.assigned += await assignForCampaign(sb, campaign, config, now, send, audit);
      await sb.from("phishing_campaigns").update({ training_evaluated_at: iso }).eq("id", campaign.id);
    } catch (err) {
      report.errors.push(`training for ${campaign.id}: ${(err as Error).message}`);
    }
  }

  // 5. Reminders and escalations.
  const open = await readAllRows<AssignmentRow>(() => sb.from("training_assignments").select(ASSIGNMENT_COLUMNS).is("completed_at", null).is("waived_at", null));
  if (!open.ok) report.errors.push(`reminders: ${open.error.message}`);
  const ruleCache = new Map<string, TrainingRule | null | "unread">();
  const companyCache = new Map<string, string | null>();
  // The run stops at one it can't record: each more would be an email sent again next time.
  const recorded = async (id: string, patch: Record<string, unknown>): Promise<boolean> => {
    try {
      await saveForSure("a sent reminder", () => sb.from("training_assignments").update(patch).eq("id", id));
      return true;
    } catch (err) {
      report.errors.push(`assignment ${id}: ${(err as Error).message}`);
      return false;
    }
  };
  for (const a of open.ok ? open.rows : []) {
    let rule: TrainingRule | null = null;
    if (a.rule_id) {
      if (!ruleCache.has(a.rule_id)) {
        const { data, error } = await sb.from("training_rules").select(RULE_COLUMNS).eq("id", a.rule_id).maybeSingle();
        if (error) report.errors.push(`training rule ${a.rule_id}: ${error.message}`);
        ruleCache.set(a.rule_id, error ? "unread" : ((data as TrainingRule | null) ?? null));
      }
      const cached = ruleCache.get(a.rule_id) ?? null;
      if (cached === "unread") continue;
      rule = cached;
    }
    const action = nextTrainingAction(a, rule, now);
    if (!action) continue;
    if (action.type === "remind") {
      if (!companyCache.has(a.owner)) companyCache.set(a.owner, await companyNameOf(sb, a.owner));
      const link = trainingUrl(config.siteUrl, signAssignmentToken(secret, a.id));
      const mail = assignmentEmail(a, link, companyCache.get(a.owner) ?? null, action.reminderNumber);
      const sent = await send({ to: a.recipient_email, subject: mail.subject, html: mail.html });
      if (!sent.ok) continue;
      report.reminded++;
      if (!(await recorded(a.id, { reminder_count: a.reminder_count + 1, last_reminded_at: iso }))) break;
      await audit("training_assignment.reminded", "training_assignment", a.id, { reminder: action.reminderNumber });
    } else {
      const mail = escalationEmail(a, rule?.escalate_to_name ?? null);
      const sent = await send({ to: action.to, subject: mail.subject, html: mail.html });
      if (!sent.ok) continue;
      report.escalated++;
      if (!(await recorded(a.id, { escalated_at: iso }))) break;
      await audit("training_assignment.escalated", "training_assignment", a.id, { to: action.to });
    }
  }
  return report;
}

/** Applies the owner's training rules to one finished campaign. Returns how many assignments were created. */
export async function assignForCampaign(sb: SupabaseClient, campaign: CampaignRow, config: PhishingConfig, now: Date, send: Send, audit: Audit): Promise<number> {
  const { data: rules, error } = await sb.from("training_rules").select(RULE_COLUMNS).eq("owner", campaign.owner).eq("enabled", true);
  if (error) throw error;
  if (!rules?.length) return 0;
  const [rec, ev] = await Promise.all([
    readAllRows<{ id: string; email: string; first_name: string | null; last_name: string | null }>(() =>
      sb.from("phishing_recipients").select("id, email, first_name, last_name, delivery_status").eq("campaign_id", campaign.id).eq("delivery_status", "sent")
    ),
    readAllRows<EventRow & { id: string }>(() => sb.from("phishing_events").select("id, recipient_id, type").eq("campaign_id", campaign.id)),
  ]);
  const recipients = rowsOf(rec);
  if (recipients.length === 0) return 0;
  const events: EventRow[] = rowsOf(ev);
  const has = (id: string, t: string) => events.some((e) => e.recipient_id === id && e.type === t);
  const outcomes: RecipientOutcome[] = recipients.map((r) => ({
    email: r.email,
    name: [r.first_name, r.last_name].filter(Boolean).join(" ") || null,
    clicked: has(r.id, "clicked"),
    submitted: has(r.id, "submitted"),
    reported: has(r.id, "reported"),
  }));
  const emails = recipients.map((r) => r.email.toLowerCase());

  // "Repeat": each person's previous campaign, and whether they clicked in it.
  const clickedPreviously = new Set<string>();
  if ((rules as TrainingRule[]).some((r) => r.trigger === "repeat")) {
    const prevCampaigns = await sb.from("phishing_campaigns").select("id, window_start").eq("owner", campaign.owner).eq("status", "done").lt("window_start", campaign.window_start).order("window_start", { ascending: false }).limit(24);
    const order = rowsOf<{ id: string }>(prevCampaigns).map((c) => c.id);
    if (order.length) {
      const prevRec: Array<{ id: string; campaign_id: string; email: string }> = [];
      for (const part of chunk(emails)) {
        prevRec.push(...rowsOf(await readAllRows<{ id: string; campaign_id: string; email: string }>(() => sb.from("phishing_recipients").select("id, campaign_id, email").in("campaign_id", order).in("email", part).eq("delivery_status", "sent"))));
      }
      const latest = new Map<string, { id: string; rank: number }>();
      for (const r of prevRec) {
        const rank = order.indexOf(r.campaign_id);
        const cur = latest.get(r.email);
        if (!cur || rank < cur.rank) latest.set(r.email, { id: r.id, rank });
      }
      const ids = [...latest.values()].map((v) => v.id);
      const clickedIds = new Set<string>();
      for (const part of chunk(ids)) {
        const prevEv = await readAllRows<EventRow & { id: string }>(() => sb.from("phishing_events").select("id, recipient_id, type").in("recipient_id", part).in("type", ["clicked", "submitted"]));
        for (const e of rowsOf(prevEv)) clickedIds.add(e.recipient_id);
      }
      for (const [email, v] of latest) if (clickedIds.has(v.id)) clickedPreviously.add(email);
    }
  }

  type Existing = { id: string; recipient_email: string; course_id: string; completed_at: string | null; waived_at: string | null };
  const existing: Existing[] = [];
  for (const part of chunk(emails)) {
    existing.push(...rowsOf(await readAllRows<Existing>(() => sb.from("training_assignments").select("id, recipient_email, course_id, completed_at, waived_at").eq("owner", campaign.owner).in("recipient_email", part))));
  }
  const planned = evaluateTrainingRules({
    rules: rules as TrainingRule[],
    outcomes,
    clickedPreviously,
    existing,
    now,
  });
  const result = await createAssignments(sb, campaign.owner, planned, { campaignId: campaign.id, assignedBy: null, config, companyName: await companyNameOf(sb, campaign.owner), now, send });
  for (const a of result.created) await audit("training_assignment.assigned", "training_assignment", a.id, { campaign_id: campaign.id, course_id: a.course_id, required: a.required, rule_id: a.rule_id });
  if (result.errors.length) throw new Error(result.errors.join("; "));
  return result.created.length;
}
