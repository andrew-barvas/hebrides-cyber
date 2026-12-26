// The lesson page, click and form events, and reports (design §6.3). Server only.
//
// Loading the lesson page records nothing: link scanners load pages too. The
// page's script posts back once it has rendered in a real browser, and that
// post is classified (tracking.ts) as a click or a scan. The landing form, when
// a template has one, posts only that it was submitted: no field value ever
// leaves the browser, and this module has nowhere to put one.
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml, sendEmail, type SendEmailInput, type SendEmailResult } from "../email";
import { liveSendingAvailable, type PhishingConfig } from "./config";
import { tokenHash, verifyToken } from "./links";
import { LESSON_INTRO, REPORTED_INTRO } from "./lesson";
import { classifyClick, type UaClass } from "./tracking";

export type LessonPage =
  | { kind: "invalid" }
  | { kind: "lesson"; preview: boolean; intro: string; clues: string[]; landing: "lesson" | "form"; reported: boolean; companyName: string | null };

type RecipientLookup = { id: string; campaign_id: string; owner: string; email: string; sent_at: string | null; token_hash: string };

async function recipientForToken(sb: SupabaseClient, token: string, config: PhishingConfig, now: Date): Promise<RecipientLookup | null> {
  const v = verifyToken(config.tokenSecret, token, now);
  if (!v || v.kind !== "r") return null;
  const { data, error } = await sb.from("phishing_recipients").select("id, campaign_id, owner, email, sent_at, token_hash").eq("id", v.id).maybeSingle();
  if (error) throw new Error(`could not read the recipient: ${error.message}`);
  const r = data as RecipientLookup | null;
  // The stored hash must match too, so a token from a deleted (retained-away) recipient is dead.
  return r && r.token_hash === tokenHash(token) ? r : null;
}

async function templateForCampaign(sb: SupabaseClient, campaignId: string): Promise<{ lesson_clues: string[]; landing: "lesson" | "form" } | null> {
  const { data: c } = await sb.from("phishing_campaigns").select("template_id").eq("id", campaignId).maybeSingle();
  if (!c) return null;
  const { data: t } = await sb.from("phishing_templates").select("lesson_clues, landing").eq("id", (c as { template_id: string }).template_id).maybeSingle();
  return (t as { lesson_clues: string[]; landing: "lesson" | "form" } | null) ?? null;
}

export async function loadLessonPage(sb: SupabaseClient, token: string, config: PhishingConfig, now: Date = new Date()): Promise<LessonPage> {
  try {
    const v = verifyToken(config.tokenSecret, token, now);
    if (!v) return { kind: "invalid" };
    if (v.kind === "t") {
      const { data } = await sb.from("phishing_templates").select("lesson_clues, landing").eq("id", v.id).maybeSingle();
      const t = data as { lesson_clues: string[]; landing: "lesson" | "form" } | null;
      return t ? { kind: "lesson", preview: true, intro: LESSON_INTRO, clues: t.lesson_clues, landing: t.landing, reported: false, companyName: null } : { kind: "invalid" };
    }
    if (v.kind !== "r") return { kind: "invalid" };
    const r = await recipientForToken(sb, token, config, now);
    if (!r) return { kind: "invalid" };
    const t = await templateForCampaign(sb, r.campaign_id);
    if (!t) return { kind: "invalid" };
    const { data: reported } = await sb.from("phishing_events").select("id").eq("recipient_id", r.id).eq("type", "reported").maybeSingle();
    const { data: owner } = await sb.from("users").select("company_name").eq("id", r.owner).maybeSingle();
    return {
      kind: "lesson",
      preview: false,
      intro: reported ? REPORTED_INTRO : LESSON_INTRO,
      clues: t.lesson_clues,
      landing: t.landing,
      reported: Boolean(reported),
      companyName: (owner as { company_name?: string | null } | null)?.company_name ?? null,
    };
  } catch {
    return { kind: "invalid" };
  }
}

/** Inserts an event once; a repeat of the same type for the same person is not an error. */
export async function recordEvent(
  sb: SupabaseClient,
  r: Pick<RecipientLookup, "id" | "campaign_id" | "owner">,
  type: "scanned" | "clicked" | "submitted" | "reported",
  extra: { uaClass?: UaClass; source?: "lesson_page" | "report_address" | "engineer" } = {},
  now: Date = new Date(),
): Promise<"recorded" | "already" | "error"> {
  const { error } = await sb.from("phishing_events").insert({
    recipient_id: r.id,
    campaign_id: r.campaign_id,
    owner: r.owner,
    type,
    at: now.toISOString(),
    ua_class: extra.uaClass ?? null,
    source: extra.source ?? null,
  });
  if (!error) return "recorded";
  return error.code === "23505" ? "already" : "error";
}

export type LessonEventInput = { token: string; event: "loaded" | "submitted"; ua: string | null; webdriver: boolean };

/**
 * A post from the lesson page. "loaded" is a click (or a scan); "submitted"
 * is the landing form, only for a template that has one. Test-send links
 * record nothing.
 */
export async function handleLessonEvent(sb: SupabaseClient, input: LessonEventInput, config: PhishingConfig, now: Date = new Date()): Promise<{ status: "recorded" | "ignored" | "invalid" | "error"; type?: string }> {
  const v = verifyToken(config.tokenSecret, input.token, now);
  if (!v) return { status: "invalid" };
  if (v.kind === "t") return { status: "ignored" };
  if (v.kind !== "r") return { status: "invalid" };
  const r = await recipientForToken(sb, input.token, config, now);
  if (!r) return { status: "invalid" };
  const click = classifyClick({ ua: input.ua, webdriver: input.webdriver, sentAt: r.sent_at, now });
  if (input.event === "loaded") {
    const outcome = await recordEvent(sb, r, click.type, { uaClass: click.uaClass, source: "lesson_page" }, now);
    return { status: outcome === "error" ? "error" : "recorded", type: click.type };
  }
  // A scanner doesn't fill in forms; a submit from one is ignored.
  if (click.type === "scanned") return { status: "ignored" };
  const t = await templateForCampaign(sb, r.campaign_id);
  if (t?.landing !== "form") return { status: "ignored" };
  await recordEvent(sb, r, "clicked", { uaClass: click.uaClass, source: "lesson_page" }, now);
  const outcome = await recordEvent(sb, r, "submitted", { uaClass: click.uaClass, source: "lesson_page" }, now);
  return { status: outcome === "error" ? "error" : "recorded", type: "submitted" };
}

const TOKEN_IN_TEXT = /\/lesson\/(r\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.[A-Za-z0-9_-]{43})/g;

/** The lesson-link tokens in a forwarded email's text or HTML. Pure. */
export function tokensInReport(text: string): string[] {
  return [...new Set([...text.slice(0, 500_000).matchAll(TOKEN_IN_TEXT)].map((m) => m[1]))].slice(0, 5);
}

export function wellSpottedEmail(companyName: string | null): { subject: string; html: string } {
  const org = companyName ? escapeHtml(companyName) : "your organisation";
  return {
    subject: "Well spotted, and thank you for reporting it",
    html: `<p>Hello,</p><p>The email you reported was a practice phishing email sent by ${org} to help everyone get better at spotting them.</p><p><strong>Well spotted.</strong> Reporting is exactly the right thing to do: it's what lets your organisation protect everyone else who received the same email. Please keep reporting anything that looks off, even if you're not sure.</p><p>Nothing more is needed from you.</p>`,
  };
}

/**
 * Records a report. A new report from a live campaign also sends the
 * reporter a short "well spotted" thank-you (only while live sending is on).
 */
export async function recordReport(
  sb: SupabaseClient,
  recipientId: string,
  source: "report_address" | "engineer",
  config: PhishingConfig,
  opts: { now?: Date; send?: (i: SendEmailInput) => Promise<SendEmailResult> } = {},
): Promise<{ status: "recorded" | "already" | "not_found" | "error"; thanked: boolean }> {
  const now = opts.now ?? new Date();
  const { data, error } = await sb.from("phishing_recipients").select("id, campaign_id, owner, email").eq("id", recipientId).maybeSingle();
  if (error) return { status: "error", thanked: false };
  const r = data as (Pick<RecipientLookup, "id" | "campaign_id" | "owner"> & { email: string }) | null;
  if (!r) return { status: "not_found", thanked: false };
  const outcome = await recordEvent(sb, r, "reported", { source }, now);
  if (outcome !== "recorded" || !liveSendingAvailable(config)) return { status: outcome, thanked: false };
  const { data: owner } = await sb.from("users").select("company_name").eq("id", r.owner).maybeSingle();
  const mail = wellSpottedEmail((owner as { company_name?: string | null } | null)?.company_name ?? null);
  const sent = await (opts.send ?? sendEmail)({ to: r.email, subject: mail.subject, html: mail.html });
  return { status: "recorded", thanked: sent.ok };
}

/** A forwarded report: every valid lesson token in it counts as that person reporting. */
export async function handleInboundReport(sb: SupabaseClient, text: string, config: PhishingConfig, opts: { now?: Date; send?: (i: SendEmailInput) => Promise<SendEmailResult> } = {}): Promise<{ recorded: number }> {
  const now = opts.now ?? new Date();
  let recorded = 0;
  let lost = 0;
  for (const token of tokensInReport(text)) {
    const r = await recipientForToken(sb, token, config, now);
    if (!r) continue;
    const out = await recordReport(sb, r.id, "report_address", config, opts);
    if (out.status === "recorded") recorded++;
    if (out.status === "error") lost++;
  }
  // The mail provider sends it again on an error. A report already saved counts once.
  if (lost > 0) throw new Error(`${lost} report(s) could not be saved`);
  return { recorded };
}
