// Reading and writing simulation templates (migration 089). Server only.
//
// Every save runs templateChecks.ts and stores the sanitised body and the
// results; a draft is edited in place (clearing any approval), anything else
// gets a new draft version in the same family, so a campaign that sent the
// old version keeps its exact text. Approval goes through approval.ts.
import type { SupabaseClient } from "@supabase/supabase-js";
import { sendEmail, type SendEmailInput, type SendEmailResult } from "../email";
import { decideApproval, editMode, type TemplateStatus } from "./approval";
import type { PhishingConfig } from "./config";
import { lessonUrl, signTestToken } from "./links";
import { renderTestPreview } from "./render";
import { decideSend, pickSimulationDomain, REFUSAL_MESSAGES, validateSenderLocalPart } from "./sender";
import { checksPassed, checkTemplate, type CheckResults } from "./templateChecks";

export const TEMPLATE_COLUMNS =
  "id, owner, family_id, version, name, subject, sender_name, sender_local_part, body_html, body_text, lesson_clues, difficulty, landing, status, check_results, created_by, updated_by, approved_by, approved_at, sole_approver, reviewed_by, reviewed_at, retired_at, created_at, updated_at";

export type TemplateRow = {
  id: string;
  owner: string | null;
  family_id: string;
  version: number;
  name: string;
  subject: string;
  sender_name: string;
  sender_local_part: string;
  body_html: string;
  body_text: string;
  lesson_clues: string[];
  difficulty: "easy" | "medium" | "hard";
  landing: "lesson" | "form";
  status: TemplateStatus;
  check_results: CheckResults | Record<string, never>;
  created_by: string | null;
  updated_by: string | null;
  approved_by: string | null;
  approved_at: string | null;
  sole_approver: boolean;
  reviewed_by: string | null;
  reviewed_at: string | null;
  retired_at: string | null;
  created_at: string;
  updated_at: string;
};

export type TemplateFields = {
  name: string;
  subject: string;
  senderName: string;
  senderLocalPart: string;
  bodyHtml: string;
  lessonClues: string[];
  difficulty: "easy" | "medium" | "hard";
  landing: "lesson" | "form";
};

export type StoreResult<T> = { ok: true; value: T } | { ok: false; status: number; error: string };
const fail = <T>(status: number, error: string): StoreResult<T> => ({ ok: false, status, error });

/** Where our own hosted images live; the only images a template may keep. */
export function hostedImageBase(config: Pick<PhishingConfig, "siteUrl">): string {
  return `${config.siteUrl}/phishing-assets/`;
}

export async function companyNameOf(sb: SupabaseClient, owner: string | null): Promise<string | null> {
  if (!owner) return null;
  const { data } = await sb.from("users").select("company_name").eq("id", owner).maybeSingle();
  return ((data as { company_name?: string | null } | null)?.company_name ?? null) || null;
}

function checkedColumns(fields: TemplateFields, config: PhishingConfig, companyName: string | null, now: Date) {
  const checked = checkTemplate(
    { name: fields.name, subject: fields.subject, senderName: fields.senderName, senderLocalPart: fields.senderLocalPart, bodyHtml: fields.bodyHtml, lessonClues: fields.lessonClues },
    { hostedImageBase: hostedImageBase(config), companyName, now },
  );
  return {
    name: fields.name.trim(),
    subject: fields.subject.trim(),
    sender_name: fields.senderName.trim(),
    sender_local_part: checked.senderLocalPart,
    body_html: checked.bodyHtml,
    body_text: checked.bodyText,
    lesson_clues: checked.lessonClues.slice(0, 5),
    difficulty: fields.difficulty,
    landing: fields.landing,
    check_results: checked.results,
  };
}

export async function loadTemplate(sb: SupabaseClient, id: string): Promise<TemplateRow | null> {
  const { data, error } = await sb.from("phishing_templates").select(TEMPLATE_COLUMNS).eq("id", id).maybeSingle();
  if (error) throw error;
  return (data as TemplateRow | null) ?? null;
}

export async function createTemplate(
  sb: SupabaseClient,
  input: { owner: string | null; fields: TemplateFields; actorId: string; config: PhishingConfig; now?: Date },
): Promise<StoreResult<TemplateRow>> {
  const now = input.now ?? new Date();
  const senderProblem = validateSenderLocalPart(input.fields.senderLocalPart.trim().toLowerCase());
  if (senderProblem) return fail(400, senderProblem);
  const cols = checkedColumns(input.fields, input.config, await companyNameOf(sb, input.owner), now);
  const { data, error } = await sb
    .from("phishing_templates")
    .insert({ ...cols, owner: input.owner, status: "draft", created_by: input.actorId, updated_by: input.actorId })
    .select(TEMPLATE_COLUMNS)
    .single();
  if (error || !data) return fail(500, error?.message ?? "Could not save the template.");
  return { ok: true, value: data as TemplateRow };
}

/** Saves an edit: in place for a draft, otherwise as a new draft version. */
export async function updateTemplate(
  sb: SupabaseClient,
  existing: TemplateRow,
  input: { fields: TemplateFields; actorId: string; config: PhishingConfig; now?: Date },
): Promise<StoreResult<{ template: TemplateRow; newVersion: boolean }>> {
  const now = input.now ?? new Date();
  const senderProblem = validateSenderLocalPart(input.fields.senderLocalPart.trim().toLowerCase());
  if (senderProblem) return fail(400, senderProblem);
  const cols = checkedColumns(input.fields, input.config, await companyNameOf(sb, existing.owner), now);
  if (editMode(existing.status) === "in_place") {
    const { data, error } = await sb
      .from("phishing_templates")
      .update({ ...cols, updated_by: input.actorId, updated_at: now.toISOString(), approved_by: null, approved_at: null, sole_approver: false, reviewed_by: null, reviewed_at: null })
      .eq("id", existing.id)
      .eq("status", "draft")
      .select(TEMPLATE_COLUMNS)
      .maybeSingle();
    if (error) return fail(500, error.message);
    if (!data) return fail(409, "The template changed while you were editing it. Reload and try again.");
    return { ok: true, value: { template: data as TemplateRow, newVersion: false } };
  }
  const { data: latest, error: vErr } = await sb.from("phishing_templates").select("version").eq("family_id", existing.family_id).order("version", { ascending: false }).limit(1).maybeSingle();
  if (vErr) return fail(500, vErr.message);
  const version = ((latest as { version: number } | null)?.version ?? existing.version) + 1;
  const { data, error } = await sb
    .from("phishing_templates")
    .insert({ ...cols, owner: existing.owner, family_id: existing.family_id, version, status: "draft", created_by: input.actorId, updated_by: input.actorId })
    .select(TEMPLATE_COLUMNS)
    .single();
  if (error || !data) return fail(500, error?.message ?? "Could not save the new version.");
  return { ok: true, value: { template: data as TemplateRow, newVersion: true } };
}

/** How many of our engineers there are (for the sole-engineer exception). */
export async function engineerCount(sb: SupabaseClient): Promise<number> {
  const { count, error } = await sb.from("users").select("id", { count: "exact", head: true }).eq("is_admin", true);
  // Never "only one": that is what lets someone approve their own template.
  if (error || count === null) throw new Error(`could not count the engineers: ${error?.message ?? "no count"}`);
  return count;
}

/** The account owner and their team admins: the people who can approve that account's templates. */
export async function customerApprovers(sb: SupabaseClient, owner: string): Promise<string[]> {
  const ids = new Set([owner]);
  const { data: team, error } = await sb.from("teams").select("id").eq("owner_id", owner).maybeSingle();
  if (error) throw new Error(`could not read the team: ${error.message}`);
  if (team) {
    const { data: admins, error: adminsError } = await sb.from("team_members").select("user_id").eq("team_id", (team as { id: string }).id).eq("role", "admin");
    if (adminsError) throw new Error(`could not read the team's admins: ${adminsError.message}`);
    for (const a of (admins ?? []) as Array<{ user_id: string }>) ids.add(a.user_id);
  }
  return [...ids];
}

export async function approveTemplate(
  sb: SupabaseClient,
  template: TemplateRow,
  approver: { userId: string; isEngineer: boolean },
  now: Date = new Date(),
): Promise<StoreResult<TemplateRow>> {
  const approvers = template.owner ? await customerApprovers(sb, template.owner) : [];
  const decision = decideApproval(
    { owner: template.owner, created_by: template.created_by, status: template.status, checksPassed: checksPassed(template.check_results) },
    {
      userId: approver.userId,
      isEngineer: approver.isEngineer,
      isCustomerApprover: approvers.includes(approver.userId),
      customerApproverCount: approvers.length,
      engineerCount: approver.isEngineer ? await engineerCount(sb) : 1,
    },
  );
  if (!decision.ok) return fail(409, decision.reason);
  const u = decision.update;
  const at = now.toISOString();
  const patch: Record<string, unknown> = { status: u.status, updated_at: at };
  if (u.approved_by) Object.assign(patch, { approved_by: u.approved_by, approved_at: at, sole_approver: u.sole_approver ?? false });
  if (u.reviewed_by) Object.assign(patch, { reviewed_by: u.reviewed_by, reviewed_at: at });
  const { data, error } = await sb.from("phishing_templates").update(patch).eq("id", template.id).eq("status", template.status).select(TEMPLATE_COLUMNS).maybeSingle();
  if (error) return fail(500, error.message);
  if (!data) return fail(409, "The template changed while you were approving it. Reload and try again.");
  return { ok: true, value: data as TemplateRow };
}

export async function retireTemplate(sb: SupabaseClient, template: TemplateRow, actorId: string, now: Date = new Date()): Promise<StoreResult<TemplateRow>> {
  if (template.status === "retired") return fail(409, "This template is already retired.");
  const { data, error } = await sb
    .from("phishing_templates")
    .update({ status: "retired", retired_at: now.toISOString(), updated_by: actorId, updated_at: now.toISOString() })
    .eq("id", template.id)
    .select(TEMPLATE_COLUMNS)
    .single();
  if (error || !data) return fail(500, error?.message ?? "Could not retire the template.");
  return { ok: true, value: data as TemplateRow };
}

/**
 * A test send: a preview to the signed-in author's own address only, from
 * our transactional sender, never counted. The link shows the lesson and
 * records nothing.
 */
export async function sendTemplateTest(
  template: TemplateRow,
  input: { callerEmail: string | null; config: PhishingConfig; companyName: string | null; now?: Date; send?: (i: SendEmailInput) => Promise<SendEmailResult> },
): Promise<StoreResult<{ to: string }>> {
  const now = input.now ?? new Date();
  const decision = decideSend({ mode: "test", to: input.callerEmail ?? "", callerEmail: input.callerEmail });
  if (!decision.ok) return fail(400, REFUSAL_MESSAGES[decision.reason]);
  if (!input.config.tokenSecret) return fail(503, "Link signing isn't configured (PHISHING_TOKEN_SECRET), so a test can't include its link.");
  const link = lessonUrl(input.config.landingBaseUrl, signTestToken(input.config.tokenSecret, template.id, now));
  const preview = renderTestPreview(template, { firstName: "Alex", lastName: "Sample", department: "Operations", companyName: input.companyName, date: now, link }, pickSimulationDomain(input.config.simulationDomains, template.id));
  const sent = await (input.send ?? sendEmail)({ to: decision.to, subject: preview.subject, html: preview.html });
  if (!sent.ok) return fail(502, `The test email couldn't be sent: ${sent.error ?? "unknown error"}`);
  return { ok: true, value: { to: decision.to } };
}

/** The template as the editor and reviewer see it, with a rendered preview. */
export function templatePreviewHtml(template: Pick<TemplateRow, "body_html">, companyName: string | null, now: Date = new Date()): string {
  return template.body_html
    .replace(/\{\{\s*first_name\s*\}\}/gi, "Alex")
    .replace(/\{\{\s*last_name\s*\}\}/gi, "Sample")
    .replace(/\{\{\s*department\s*\}\}/gi, "Operations")
    .replace(/\{\{\s*company_name\s*\}\}/gi, (companyName ?? "your organisation").replace(/[<>&"]/g, ""))
    .replace(/\{\{\s*date\s*\}\}/gi, new Intl.DateTimeFormat("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "Europe/London" }).format(now))
    .replace(/\{\{\s*link\s*\}\}/gi, "#lesson-link");
}
