// Authorisations and campaigns (migration 089, design §3.3, §4). Server only.
//
// A campaign is built from an approved template (ours, or the customer's
// own), under a current authorisation, for recipients whose email domain the
// authorisation covers. It starts as a draft. Scheduling it needs live
// sending to be available (config.ts), so while PHISHING_ENABLED is off a
// campaign can be built and previewed but never sent.
import { randomUUID } from "node:crypto";
import { readAllRows } from "../pagedRead";
import type { SupabaseClient } from "@supabase/supabase-js";
import { isOwnDomain, liveSendingAvailable, normaliseDomain, type PhishingConfig } from "./config";
import { signRecipientToken, tokenHash } from "./links";
import { parseRecipientList, type RejectedLine } from "./recipients";
import { campaignTrend, recommendations, summariseCampaign, type CampaignSummary, type EventRow, type EventType, type RecipientRow } from "./results";
import { authorizationProblem, campaignWindowProblem, normaliseEmail, REFUSAL_MESSAGES, type AuthorizationWindow } from "./sender";
import type { StoreResult } from "./templateStore";
import { planSendTimes } from "./tracking";

const fail = <T>(status: number, error: string): StoreResult<T> => ({ ok: false, status, error });
const DAY_MS = 24 * 60 * 60 * 1000;
/** An authorisation lasts at most a year from signing. */
export const MAX_AUTHORIZATION_DAYS = 366;

export const AUTHORIZATION_COLUMNS = "id, owner, authorised_by_name, authorised_by_email, domains, scope, window_start, window_end, signed_at, expires_at, revoked_at, revoked_reason, notes, recorded_by, created_at";
export const CAMPAIGN_COLUMNS = "id, owner, authorization_id, template_id, template_version, name, difficulty, window_start, window_end, status, summary, training_evaluated_at, created_by, created_at, updated_at, completed_at";

export type AuthorizationRow = AuthorizationWindow & {
  id: string;
  owner: string;
  authorised_by_name: string;
  authorised_by_email: string;
  domains: string[];
  scope: "all_staff" | "listed";
  signed_at: string;
  revoked_reason: string | null;
  notes: string | null;
  recorded_by: string | null;
  created_at: string;
};

export type CampaignStatus = "draft" | "scheduled" | "sending" | "paused" | "done" | "cancelled";
export type CampaignRow = {
  id: string;
  owner: string;
  authorization_id: string;
  template_id: string;
  template_version: number;
  name: string;
  difficulty: string;
  window_start: string;
  window_end: string;
  status: CampaignStatus;
  summary: CampaignSummary | null;
  training_evaluated_at: string | null;
  created_by: string | null;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
};

export type AuthorizationInput = {
  authorisedByName: string;
  authorisedByEmail: string;
  domains: string[];
  scope: "all_staff" | "listed";
  windowStart: Date;
  windowEnd: Date;
  signedAt: Date;
  expiresAt: Date;
  notes: string | null;
};

/** Problems with an authorisation as recorded; empty when it can be saved. Pure. */
export function authorizationInputProblems(a: AuthorizationInput): string[] {
  const out: string[] = [];
  if (!a.authorisedByName.trim()) out.push("Name the person who signed the authorisation.");
  if (!normaliseEmail(a.authorisedByEmail)) out.push("The signatory's email address isn't valid.");
  const domains = a.domains.map((d) => normaliseDomain(d));
  if (domains.length === 0) out.push("List at least one of the customer's own staff email domains.");
  if (domains.some((d) => d === null)) out.push("One of the domains isn't a valid domain name.");
  if (domains.some((d) => d && isOwnDomain(d))) out.push("Our own domains can't be in an authorisation.");
  if (!(a.windowEnd > a.windowStart)) out.push("The sending window must end after it starts.");
  if (!(a.expiresAt > a.signedAt)) out.push("The authorisation must expire after it was signed.");
  if (a.expiresAt.getTime() - a.signedAt.getTime() > MAX_AUTHORIZATION_DAYS * DAY_MS) out.push("An authorisation can last at most a year; record a new one after that.");
  if (a.windowStart < a.signedAt) out.push("The sending window can't start before the authorisation was signed.");
  if (a.windowEnd > a.expiresAt) out.push("The sending window must end before the authorisation expires.");
  return out;
}

export async function createAuthorization(sb: SupabaseClient, owner: string, input: AuthorizationInput, actorId: string): Promise<StoreResult<AuthorizationRow>> {
  const problems = authorizationInputProblems(input);
  if (problems.length) return fail(400, problems.join(" "));
  const { data, error } = await sb
    .from("phishing_authorizations")
    .insert({
      owner,
      authorised_by_name: input.authorisedByName.trim(),
      authorised_by_email: normaliseEmail(input.authorisedByEmail),
      domains: [...new Set(input.domains.map((d) => normaliseDomain(d) as string))],
      scope: input.scope,
      window_start: input.windowStart.toISOString(),
      window_end: input.windowEnd.toISOString(),
      signed_at: input.signedAt.toISOString(),
      expires_at: input.expiresAt.toISOString(),
      notes: input.notes,
      recorded_by: actorId,
    })
    .select(AUTHORIZATION_COLUMNS)
    .single();
  if (error || !data) return fail(500, error?.message ?? "Could not record the authorisation.");
  return { ok: true, value: data as AuthorizationRow };
}

export async function revokeAuthorization(sb: SupabaseClient, auth: AuthorizationRow, reason: string, now: Date = new Date()): Promise<StoreResult<AuthorizationRow>> {
  if (auth.revoked_at) return fail(409, "This authorisation is already revoked.");
  const { data, error } = await sb
    .from("phishing_authorizations")
    .update({ revoked_at: now.toISOString(), revoked_reason: reason.trim().slice(0, 500) || null })
    .eq("id", auth.id)
    .select(AUTHORIZATION_COLUMNS)
    .single();
  if (error || !data) return fail(500, error?.message ?? "Could not revoke the authorisation.");
  // Nothing more may be sent under it.
  await sb.from("phishing_campaigns").update({ status: "cancelled", updated_at: now.toISOString() }).eq("authorization_id", auth.id).in("status", ["draft", "scheduled", "sending", "paused"]);
  return { ok: true, value: data as AuthorizationRow };
}

export type CampaignAction = "schedule" | "pause" | "resume" | "cancel";

/** The status an action moves a campaign to, or why it can't. Pure. */
export function campaignTransition(status: CampaignStatus, action: CampaignAction, liveAvailable: boolean): { ok: true; status: CampaignStatus } | { ok: false; reason: string } {
  switch (action) {
    case "schedule":
      if (status !== "draft") return { ok: false, reason: "Only a draft campaign can be scheduled." };
      if (!liveAvailable) return { ok: false, reason: `${REFUSAL_MESSAGES.disabled} The campaign stays a draft until then.` };
      return { ok: true, status: "scheduled" };
    case "pause":
      return status === "scheduled" || status === "sending" ? { ok: true, status: "paused" } : { ok: false, reason: "Only a scheduled or sending campaign can be paused." };
    case "resume":
      if (status !== "paused") return { ok: false, reason: "Only a paused campaign can be resumed." };
      if (!liveAvailable) return { ok: false, reason: REFUSAL_MESSAGES.disabled };
      return { ok: true, status: "scheduled" };
    case "cancel":
      return ["draft", "scheduled", "sending", "paused"].includes(status) ? { ok: true, status: "cancelled" } : { ok: false, reason: "This campaign has already finished." };
  }
}

export async function changeCampaignStatus(sb: SupabaseClient, campaign: CampaignRow, action: CampaignAction, config: PhishingConfig, now: Date = new Date()): Promise<StoreResult<CampaignRow>> {
  const t = campaignTransition(campaign.status, action, liveSendingAvailable(config));
  if (!t.ok) return fail(409, t.reason);
  if (action === "schedule" || action === "resume") {
    const { data: auth } = await sb.from("phishing_authorizations").select(AUTHORIZATION_COLUMNS).eq("id", campaign.authorization_id).maybeSingle();
    const problem = authorizationProblem(auth as AuthorizationRow | null, new Date(Math.max(now.getTime(), new Date(campaign.window_start).getTime())));
    if (problem) return fail(409, REFUSAL_MESSAGES[problem]);
  }
  const { data, error } = await sb.from("phishing_campaigns").update({ status: t.status, updated_at: now.toISOString() }).eq("id", campaign.id).eq("status", campaign.status).select(CAMPAIGN_COLUMNS).maybeSingle();
  if (error) return fail(500, error.message);
  if (!data) return fail(409, "The campaign changed meanwhile. Reload and try again.");
  return { ok: true, value: data as CampaignRow };
}

export type CampaignInput = {
  owner: string;
  authorizationId: string;
  templateId: string;
  name: string;
  windowStart: Date;
  windowEnd: Date;
  recipientsText: string;
  actorId: string;
};

export async function createCampaign(sb: SupabaseClient, input: CampaignInput, config: PhishingConfig): Promise<StoreResult<{ campaign: CampaignRow; recipients: number; rejected: RejectedLine[] }>> {
  if (!config.tokenSecret) return fail(503, "Link signing isn't configured (PHISHING_TOKEN_SECRET), so recipients' links can't be made.");
  const { data: auth, error: aErr } = await sb.from("phishing_authorizations").select(AUTHORIZATION_COLUMNS).eq("id", input.authorizationId).maybeSingle();
  if (aErr) return fail(500, aErr.message);
  const authorization = auth as AuthorizationRow | null;
  if (!authorization || authorization.owner !== input.owner) return fail(404, "That authorisation isn't on this account.");
  const windowProblem = campaignWindowProblem({ window_start: input.windowStart, window_end: input.windowEnd }, authorization);
  if (windowProblem) return fail(400, windowProblem);

  const { data: tpl, error: tErr } = await sb.from("phishing_templates").select("id, owner, version, status, difficulty").eq("id", input.templateId).maybeSingle();
  if (tErr) return fail(500, tErr.message);
  const template = tpl as { id: string; owner: string | null; version: number; status: string; difficulty: string } | null;
  if (!template || (template.owner !== null && template.owner !== input.owner)) return fail(404, "That template isn't available to this account.");
  if (template.status !== "approved") return fail(409, "Only an approved template can be used in a campaign.");

  const { recipients, rejected } = parseRecipientList(input.recipientsText, authorization.domains);
  if (recipients.length === 0) return fail(400, "Add at least one person whose email domain the authorisation covers.");

  const { data: created, error: cErr } = await sb
    .from("phishing_campaigns")
    .insert({
      owner: input.owner,
      authorization_id: authorization.id,
      template_id: template.id,
      template_version: template.version,
      name: input.name.trim(),
      difficulty: template.difficulty,
      window_start: input.windowStart.toISOString(),
      window_end: input.windowEnd.toISOString(),
      status: "draft",
      created_by: input.actorId,
    })
    .select(CAMPAIGN_COLUMNS)
    .single();
  if (cErr || !created) return fail(500, cErr?.message ?? "Could not create the campaign.");
  const campaign = created as CampaignRow;

  const ids = recipients.map(() => randomUUID());
  const times = planSendTimes(ids, input.windowStart, input.windowEnd, campaign.id);
  const rows = recipients.map((r, i) => ({
    id: ids[i],
    campaign_id: campaign.id,
    owner: input.owner,
    ...r,
    token_hash: tokenHash(signRecipientToken(config.tokenSecret as string, ids[i])),
    send_after: (times.get(ids[i]) as Date).toISOString(),
  }));
  const { error: rErr } = await sb.from("phishing_recipients").insert(rows);
  if (rErr) {
    await sb.from("phishing_campaigns").delete().eq("id", campaign.id);
    return fail(500, rErr.message);
  }
  return { ok: true, value: { campaign, recipients: rows.length, rejected } };
}

export type PersonResult = { id: string; email: string; name: string | null; department: string | null; delivery_status: string; sent_at: string | null; events: EventType[] };

export type CampaignResults = {
  summary: CampaignSummary;
  previous: { id: string; name: string; summary: Pick<CampaignSummary, "reportRate" | "clickRate"> } | null;
  trend: ReturnType<typeof campaignTrend>;
  recommendations: string[];
  people: PersonResult[];
};

/** A campaign's aggregates, trend against the account's previous campaign, and (for the account owner or our engineer) per-person rows. */
export async function loadCampaignResults(sb: SupabaseClient, campaign: CampaignRow, opts: { includePeople: boolean }): Promise<CampaignResults> {
  const [rec, ev] = await Promise.all([
    readAllRows<RecipientRow & { email: string; first_name: string | null; last_name: string | null; sent_at: string | null }>(() =>
      sb.from("phishing_recipients").select("id, email, first_name, last_name, department, delivery_status, sent_at").eq("campaign_id", campaign.id)
    ),
    readAllRows<EventRow & { id: string }>(() => sb.from("phishing_events").select("id, recipient_id, type").eq("campaign_id", campaign.id)),
  ]);
  if (!rec.ok) throw rec.error;
  if (!ev.ok) throw ev.error;
  const recipients = rec.rows;
  const events: EventRow[] = ev.rows;
  // After retention only the stored summary remains.
  const summary = recipients.length === 0 && campaign.summary ? campaign.summary : summariseCampaign(recipients, events);

  const { data: prevRows, error: prevError } = await sb
    .from("phishing_campaigns")
    .select("id, name, summary, window_start")
    .eq("owner", campaign.owner)
    .eq("status", "done")
    .lt("window_start", campaign.window_start)
    .order("window_start", { ascending: false })
    .limit(1);
  if (prevError) throw prevError;
  const prev = ((prevRows ?? []) as Array<{ id: string; name: string; summary: CampaignSummary | null }>)[0];
  const previous = prev?.summary ? { id: prev.id, name: prev.name, summary: { reportRate: prev.summary.reportRate, clickRate: prev.summary.clickRate } } : null;

  const byRecipient = new Map<string, EventType[]>();
  for (const e of events) byRecipient.set(e.recipient_id, [...(byRecipient.get(e.recipient_id) ?? []), e.type]);
  const people: PersonResult[] = opts.includePeople
    ? recipients
        .map((r) => ({
          id: r.id,
          email: r.email,
          name: [r.first_name, r.last_name].filter(Boolean).join(" ") || null,
          department: r.department,
          delivery_status: r.delivery_status,
          sent_at: r.sent_at,
          events: byRecipient.get(r.id) ?? [],
        }))
        .sort((a, b) => a.email.localeCompare(b.email))
    : [];
  return { summary, previous, trend: campaignTrend(summary, previous?.summary ?? null), recommendations: recommendations(summary), people };
}
