// What a quote for a test says, and until when it can be accepted (migration
// 215). Pure, and safe to use on a page.

export const VAT_KINDS = ["none", "extra", "included"] as const;
export type Vat = (typeof VAT_KINDS)[number];
export const VAT_LABEL: Record<Vat, string> = { none: "No VAT to pay", extra: "Plus VAT", included: "VAT included" };
/** The UK standard rate. */
const VAT_PERCENT = 20;

/** The longest a quote can stay open. */
export const MAX_VALID_DAYS = 90;
export const USUAL_VALID_DAYS = 30;
export const MAX_QUOTES_A_REQUEST = 20;

export type Quote = {
  id: string;
  request_id: string;
  owner: string;
  status: "sent" | "accepted" | "declined" | "withdrawn";
  reference: string;
  scan_profile: "safe" | "exposure" | "offensive";
  systems: string[];
  includes: string;
  days: number;
  price_pence: number;
  vat: Vat;
  valid_until: string;
  sent_at: string;
  /** Becomes the engagement's created_by. */
  sent_by: string;
  answered_at: string | null;
  accepted_name: string | null;
  decline_reason: string;
};
/** What the customer is shown. */
export type CustomerQuote = Omit<Quote, "owner" | "scan_profile" | "sent_by">;

const DAY = 86_400_000;
export const dayAfter = (days: number, now = new Date()): string => new Date(now.getTime() + days * DAY).toISOString().slice(0, 10);

/** The last day counts, to midnight UTC. */
export const hasRunOut = (q: Pick<Quote, "valid_until">, now = new Date()): boolean => q.valid_until < now.toISOString().slice(0, 10);

export function validUntilProblem(day: string, now = new Date()): string | null {
  const t = Date.parse(`${day}T00:00:00Z`);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day) || Number.isNaN(t) || new Date(t).toISOString().slice(0, 10) !== day) return "Choose the last day it can be accepted.";
  return day < dayAfter(1, now) || day > dayAfter(MAX_VALID_DAYS, now) ? `The last day has to be between tomorrow and ${MAX_VALID_DAYS} days from now.` : null;
}

export function pounds(pence: number): string {
  return (pence / 100).toLocaleString("en-GB", { style: "currency", currency: "GBP", minimumFractionDigits: pence % 100 ? 2 : 0, maximumFractionDigits: 2 });
}

/** A typed amount in pence, or null when it isn't one. */
export function readPounds(typed: string): number | null {
  const m = /^(\d{1,3}(?:,\d{3})+|\d+)(?:\.(\d{1,2}))?$/.exec(typed.trim().replace(/^£\s*/, ""));
  return m ? Number(m[1].replace(/,/g, "")) * 100 + Number((m[2] ?? "").padEnd(2, "0")) : null;
}

export function priceText({ price_pence, vat }: Pick<Quote, "price_pence" | "vat">): string {
  const price = pounds(price_pence);
  if (vat === "included") return `${price}, including VAT`;
  if (vat === "none") return `${price}, with no VAT to pay`;
  return `${price} plus VAT (${pounds(price_pence + Math.round((price_pence * VAT_PERCENT) / 100))} in all, at ${VAT_PERCENT}%)`;
}

export const daysText = (days: number): string => `${days} day${days === 1 ? "" : "s"} of testing and reporting`;

/** Said wherever a quote can be accepted, and on its PDF, so neither can be read as more than it is. */
export const WHAT_ACCEPTING_MEANS =
  "Accepting books the test at this price. It doesn't give us permission to test, and you don't pay anything here. We'll send you a contract and an invoice. Nothing is tested until you've signed the contract, proved the domains are yours and given permission for each system.";
