// Training assignments (migration 089, design §6.8). Server only.
//
// Assignments are created from training rules when a campaign finishes
// (job.ts) or by hand. Every email to staff is supportive and never says
// "you failed"; none is sent unless live sending is available (config.ts).
import { randomUUID } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml, sendEmail, type SendEmailInput, type SendEmailResult } from "../email";
import { liveSendingAvailable, type PhishingConfig } from "./config";
import { courseById } from "./courses";
import { signAssignmentToken, tokenHash, trainingUrl, verifyToken } from "./links";
import type { PlannedAssignment } from "./trainingRules";

export const ASSIGNMENT_COLUMNS =
  "id, owner, recipient_email, recipient_name, course_id, rule_id, campaign_id, required, assigned_by, assigned_at, due_at, completed_at, score, reminder_count, last_reminded_at, escalated_at, waived_by, waived_at, waived_reason";

export type AssignmentRow = {
  id: string;
  owner: string;
  recipient_email: string;
  recipient_name: string | null;
  course_id: string;
  rule_id: string | null;
  campaign_id: string | null;
  required: boolean;
  assigned_by: string | null;
  assigned_at: string;
  due_at: string | null;
  completed_at: string | null;
  score: number | null;
  reminder_count: number;
  last_reminded_at: string | null;
  escalated_at: string | null;
  waived_by: string | null;
  waived_at: string | null;
  waived_reason: string | null;
};

type Send = (i: SendEmailInput) => Promise<SendEmailResult>;

const fmtDate = (iso: string) => new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "Europe/London" }).format(new Date(iso));

export function assignmentEmail(a: Pick<AssignmentRow, "course_id" | "required" | "due_at" | "recipient_name">, link: string, companyName: string | null, reminder: number | null): { subject: string; html: string } {
  const course = courseById(a.course_id);
  const title = course?.title ?? "Phishing awareness training";
  const org = companyName ? escapeHtml(companyName) : "Your organisation";
  const hello = a.recipient_name ? `Hello ${escapeHtml(a.recipient_name.split(" ")[0])},` : "Hello,";
  const due = a.required && a.due_at ? `<p>Please complete it by <strong>${fmtDate(a.due_at)}</strong>.</p>` : "<p>It's optional, and worth a few minutes when you have them.</p>";
  return {
    subject: reminder ? `Reminder: ${title}` : `A short course for you: ${title}`,
    html: `<p>${hello}</p><p>${org} has set you a short course: <strong>${escapeHtml(title)}</strong>${course ? ` (about ${course.minutes} minutes)` : ""}. It's there to help, not to test you, and lots of people are doing it.</p>${due}<p><a href="${escapeHtml(link)}">Start the course</a></p>`,
  };
}

export function escalationEmail(a: Pick<AssignmentRow, "course_id" | "due_at" | "recipient_email" | "recipient_name">, contactName: string | null): { subject: string; html: string } {
  const title = courseById(a.course_id)?.title ?? "Phishing awareness training";
  const who = escapeHtml(a.recipient_name ? `${a.recipient_name} (${a.recipient_email})` : a.recipient_email);
  return {
    subject: `Training past its due date: ${title}`,
    html: `<p>Hello${contactName ? ` ${escapeHtml(contactName)}` : ""},</p><p>You're the named contact for required training. ${who} hasn't yet completed <strong>${escapeHtml(title)}</strong>, which was due on ${a.due_at ? fmtDate(a.due_at) : "its due date"}.</p><p>A friendly word usually helps more than pressure: people may simply have been busy or away. If they're on leave, the account owner or you can record a waiver with a reason.</p>`,
  };
}

/** Creates the planned assignments, skipping any that already exist, and emails each person when live sending is on. */
export async function createAssignments(
  sb: SupabaseClient,
  owner: string,
  planned: readonly PlannedAssignment[],
  ctx: { campaignId: string | null; assignedBy: string | null; config: PhishingConfig; companyName: string | null; now?: Date; send?: Send },
): Promise<{ created: AssignmentRow[]; emailed: number; errors: string[] }> {
  const now = ctx.now ?? new Date();
  const created: AssignmentRow[] = [];
  const errors: string[] = [];
  let emailed = 0;
  for (const p of planned) {
    const id = randomUUID();
    const token = ctx.config.tokenSecret ? signAssignmentToken(ctx.config.tokenSecret, id) : null;
    const { data, error } = await sb
      .from("training_assignments")
      .insert({
        id,
        owner,
        recipient_email: p.email,
        recipient_name: p.name,
        course_id: p.courseId,
        rule_id: p.ruleId,
        campaign_id: ctx.campaignId,
        required: p.required,
        assigned_by: ctx.assignedBy,
        assigned_at: now.toISOString(),
        due_at: p.dueAt ? p.dueAt.toISOString() : null,
        token_hash: token ? tokenHash(token) : null,
      })
      .select(ASSIGNMENT_COLUMNS)
      .single();
    if (error) {
      // 23505: an open assignment for this person and course already exists.
      if (error.code !== "23505") errors.push(`${p.email}: ${error.message}`);
      continue;
    }
    const row = data as AssignmentRow;
    created.push(row);
    if (token && liveSendingAvailable(ctx.config)) {
      const mail = assignmentEmail(row, trainingUrl(ctx.config.siteUrl, token), ctx.companyName, null);
      const sent = await (ctx.send ?? sendEmail)({ to: row.recipient_email, subject: mail.subject, html: mail.html });
      if (sent.ok) emailed++;
    }
  }
  return { created, emailed, errors };
}

/** The assignment behind a course link, when the link is genuine and current. */
export async function assignmentForToken(sb: SupabaseClient, token: string, config: PhishingConfig): Promise<AssignmentRow | null> {
  const v = verifyToken(config.tokenSecret, token);
  if (!v || v.kind !== "a") return null;
  const { data, error } = await sb.from("training_assignments").select(`${ASSIGNMENT_COLUMNS}, token_hash`).eq("id", v.id).maybeSingle();
  if (error) throw new Error(`could not read the assignment: ${error.message}`);
  const row = data as (AssignmentRow & { token_hash: string | null }) | null;
  if (!row || row.token_hash !== tokenHash(token)) return null;
  const { token_hash: _hash, ...rest } = row;
  void _hash;
  return rest;
}
