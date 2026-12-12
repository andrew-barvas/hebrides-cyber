// Who a simulation may be sent to, and from what address (design §3, §6.2,
// §6.7). Pure.
//
// decideSend is the single gate every send goes through:
//   - a TEST goes only to the signed-in author's own address, always;
//   - a LIVE send needs PHISHING_ENABLED and a configured simulation domain
//     (config.ts), an approved template, a campaign that is sending inside
//     its window, and a current authorisation that covers the recipient's
//     email domain. Anything else is refused with a reason.
import { isOwnDomain } from "./config";

const LOCAL_PART_RE = /^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/;
const EMAIL_RE = /^[^\s@"<>(),;:\\[\]]{1,64}@([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)$/;

export function normaliseEmail(value: string | null | undefined): string | null {
  if (typeof value !== "string") return null;
  const e = value.trim().toLowerCase();
  return e.length <= 254 && EMAIL_RE.test(e) ? e : null;
}

export function emailDomain(email: string): string | null {
  const e = normaliseEmail(email);
  return e ? e.slice(e.lastIndexOf("@") + 1) : null;
}

/** Null when the part before the @ is acceptable, otherwise why not. */
export function validateSenderLocalPart(localPart: string): string | null {
  if (!LOCAL_PART_RE.test(localPart)) {
    return "The sender address can use lowercase letters, numbers, dots, hyphens and underscores, up to 64 characters, starting and ending with a letter or number.";
  }
  if (/[._-]{2}/.test(localPart)) return "The sender address can't have two dots, hyphens or underscores in a row.";
  return null;
}

/** A display name safe to put in a From header: no quotes, angle brackets, @ or line breaks. */
export function cleanDisplayName(name: string): string {
  return name
    .replace(/[\u0000-\u001f\u007f"<>@\\;,]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 80);
}

/** The From header, only ever on one of the configured simulation domains. */
export function buildFromAddress(displayName: string, localPart: string, domain: string, simulationDomains: readonly string[]): string {
  if (validateSenderLocalPart(localPart)) throw new Error("invalid sender local part");
  const d = domain.toLowerCase();
  if (!simulationDomains.includes(d) || isOwnDomain(d)) throw new Error("sender domain is not a configured simulation domain");
  const name = cleanDisplayName(displayName) || "Notifications";
  return `"${name}" <${localPart}@${d}>`;
}

/** The simulation domain a campaign sends from: stable for a campaign, spread across campaigns. */
export function pickSimulationDomain(simulationDomains: readonly string[], campaignId: string): string | null {
  if (simulationDomains.length === 0) return null;
  let h = 0;
  for (const ch of campaignId) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return simulationDomains[h % simulationDomains.length];
}

export type AuthorizationWindow = {
  domains: readonly string[];
  window_start: string;
  window_end: string;
  expires_at: string;
  revoked_at: string | null;
};

/** Null when the authorisation can be used right now, otherwise why not. */
export function authorizationProblem(auth: AuthorizationWindow | null, now: Date): SendRefusal | null {
  if (!auth) return "no_authorization";
  if (auth.revoked_at) return "authorization_revoked";
  const t = now.getTime();
  if (new Date(auth.expires_at).getTime() <= t) return "authorization_expired";
  if (t < new Date(auth.window_start).getTime() || t > new Date(auth.window_end).getTime()) return "outside_authorized_window";
  return null;
}

export type SendRefusal =
  | "invalid_recipient"
  | "test_recipient_not_caller"
  | "disabled"
  | "no_simulation_domain"
  | "no_authorization"
  | "authorization_revoked"
  | "authorization_expired"
  | "outside_authorized_window"
  | "recipient_outside_authorization"
  | "template_not_approved"
  | "campaign_not_sending"
  | "outside_campaign_window";

export const REFUSAL_MESSAGES: Record<SendRefusal, string> = {
  invalid_recipient: "That isn't a valid email address.",
  test_recipient_not_caller: "A test can only go to your own email address.",
  disabled: "Live sending is switched off until the legal and insurer sign-off is complete.",
  no_simulation_domain: "No simulation sending domain is configured yet.",
  no_authorization: "There's no signed authorisation for this campaign.",
  authorization_revoked: "The authorisation for this campaign has been revoked.",
  authorization_expired: "The authorisation for this campaign has expired.",
  outside_authorized_window: "The authorised sending window isn't open right now.",
  recipient_outside_authorization: "This person's email domain isn't covered by the authorisation, so they can't be included.",
  template_not_approved: "The template hasn't been approved.",
  campaign_not_sending: "The campaign isn't sending.",
  outside_campaign_window: "The campaign's sending window isn't open right now.",
};

export type SendDecisionInput =
  | {
      mode: "test";
      to: string;
      /** The signed-in author's own address, from their session, never from the request body. */
      callerEmail: string | null;
    }
  | {
      mode: "live";
      to: string;
      config: { enabled: boolean; simulationDomains: readonly string[] };
      authorization: AuthorizationWindow | null;
      templateStatus: string;
      campaign: { status: string; window_start: string; window_end: string };
      now: Date;
    };

export type SendDecision = { ok: true; to: string } | { ok: false; reason: SendRefusal };

export function decideSend(input: SendDecisionInput): SendDecision {
  const to = normaliseEmail(input.to);
  if (!to) return { ok: false, reason: "invalid_recipient" };

  if (input.mode === "test") {
    const caller = normaliseEmail(input.callerEmail);
    return caller && caller === to ? { ok: true, to } : { ok: false, reason: "test_recipient_not_caller" };
  }

  if (!input.config.enabled) return { ok: false, reason: "disabled" };
  if (input.config.simulationDomains.length === 0) return { ok: false, reason: "no_simulation_domain" };
  const authProblem = authorizationProblem(input.authorization, input.now);
  if (authProblem) return { ok: false, reason: authProblem };
  const domain = emailDomain(to);
  const covered = (input.authorization?.domains ?? []).map((d) => d.toLowerCase());
  if (!domain || !covered.includes(domain)) return { ok: false, reason: "recipient_outside_authorization" };
  if (input.templateStatus !== "approved") return { ok: false, reason: "template_not_approved" };
  if (input.campaign.status !== "sending") return { ok: false, reason: "campaign_not_sending" };
  const t = input.now.getTime();
  if (t < new Date(input.campaign.window_start).getTime() || t > new Date(input.campaign.window_end).getTime()) {
    return { ok: false, reason: "outside_campaign_window" };
  }
  return { ok: true, to };
}

/** A campaign's window must sit inside its authorisation's window and before it expires. Null when it does. */
export function campaignWindowProblem(
  campaign: { window_start: Date; window_end: Date },
  auth: AuthorizationWindow,
): string | null {
  const s = campaign.window_start.getTime();
  const e = campaign.window_end.getTime();
  if (!(e > s)) return "The campaign must end after it starts.";
  if (s < new Date(auth.window_start).getTime() || e > new Date(auth.window_end).getTime()) {
    return "The campaign's window must sit inside the authorised window.";
  }
  if (e > new Date(auth.expires_at).getTime()) return "The campaign must finish before the authorisation expires.";
  if (auth.revoked_at) return "The authorisation has been revoked.";
  return null;
}
