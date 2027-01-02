// The cloud services a company uses, and whether each has multi-factor
// authentication (MFA) on. Since April 2026 a Cyber Essentials assessment fails
// outright when a service offers MFA and it isn't on for everyone, and no cloud
// service can be left out of scope, so the list matters more than one "Yes".
// What it shows to be off counts over the matching self-assessment answer.
// Pure; safe in the browser. Kept in ce_profiles.cloud_services.
import { z } from "zod";

export const CLOUD_MFA = ["everyone", "admins", "off", "not_offered", "unknown"] as const;
export type CloudMfa = (typeof CLOUD_MFA)[number];
export type CloudService = { name: string; mfa: CloudMfa };

export const CLOUD_MFA_LABEL: Record<CloudMfa, string> = {
  everyone: "On for everyone",
  admins: "On for administrators only",
  off: "Off",
  not_offered: "The service doesn't offer it",
  unknown: "Not sure",
};

export const MAX_CLOUD_SERVICES = 100;
const key = (name: string) => name.trim().toLowerCase();

export const cloudServicesSchema = z
  .array(z.object({ name: z.string().trim().min(1).max(100), mfa: z.enum(CLOUD_MFA) }))
  .max(MAX_CLOUD_SERVICES)
  .refine((list) => new Set(list.map((s) => key(s.name))).size === list.length, { message: "Each service can be listed once." });

/** Services that do offer MFA, so "doesn't offer it" is a mistake. Only ones we're sure of. */
const OFFERS_MFA = [
  "Microsoft 365", "Google Workspace", "Xero", "QuickBooks", "Dropbox", "Slack", "Zoom", "GitHub", "Salesforce", "HubSpot", "Mailchimp", "Shopify", "Stripe", "Amazon Web Services", "AWS", "Microsoft Azure", "Azure",
];
const knownAs = (name: string) => OFFERS_MFA.find((known) => key(name) === key(known) || key(name).startsWith(`${key(known)} `)) ?? null;

export const MFA_EVERYONE = "user-access.mfa";
export const MFA_ADMINS = "user-access.mfa-admins";

const NAMED = 3;
function names(services: readonly CloudService[]): string {
  const all = services.map((s) => s.name);
  if (all.length > NAMED + 1) return `${all.slice(0, NAMED).join(", ")} and ${all.length - NAMED} more`;
  return all.length > 1 ? `${all.slice(0, -1).join(", ")} and ${all.at(-1)}` : all[0];
}

/** What the list shows against a "Yes" to this question, or null. Without `names` it only counts, for a document that leaves the account. */
export function cloudGap(services: readonly CloudService[] | null | undefined, questionKey: string, { names: named = true }: { names?: boolean } = {}): string | null {
  if (!services || (questionKey !== MFA_EVERYONE && questionKey !== MFA_ADMINS)) return null;
  const everyone = questionKey === MFA_EVERYONE;
  const without = services.filter((s) => s.mfa === "off" || (everyone && s.mfa === "admins"));
  const which = named ? names(without) : services.length === 1 ? "the one cloud service listed" : `${without.length} of the ${services.length} cloud services listed`;
  if (without.length) return `MFA isn't on for ${everyone ? "everyone who uses" : "the administrators of"} ${which}`;
  const wrong = services.find((s) => s.mfa === "not_offered" && knownAs(s.name));
  return wrong ? `${named ? knownAs(wrong.name) : "A service on the list"} does offer MFA, so it can't be listed as one that doesn't` : null;
}

/** What is still to find out. Not a gap: nothing is known to be wrong. */
export function cloudNotes(services: readonly CloudService[] | null | undefined, questionKey: string): string[] {
  if (!services || questionKey !== MFA_EVERYONE) return [];
  const unsure = services.filter((s) => s.mfa === "unknown");
  const without = services.filter((s) => s.mfa === "not_offered" && !knownAs(s.name));
  return [
    ...(unsure.length ? [`Find out whether MFA is on for ${names(unsure)}.`] : []),
    ...(without.length ? [`You say ${names(without)} ${without.length === 1 ? "doesn't" : "don't"} offer MFA. Check, because listing a service that does offer it fails the assessment.`] : []),
  ];
}
