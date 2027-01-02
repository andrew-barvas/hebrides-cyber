// A price for a requested test (migration 213): we send one, the customer accepts
// it or turns it down. Accepting makes an ordinary `booked` engagement, the same
// one an admin makes by hand, so every later step still has its own checks.
// Nothing here authorises, schedules or charges for anything.
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml, REPORT_MUTED, REPORT_TEXT } from "./executiveReport";
import type { Loaded } from "./engagementProgress";
import { MAX_QUOTES_A_REQUEST, WHAT_ACCEPTING_MEANS, daysText, hasRunOut, priceText, type CustomerQuote, type Quote } from "./engagementQuoteRules";

const TABLE = "engagement_quotes";
const COLUMNS = "id, request_id, owner, status, reference, scan_profile, systems, includes, days, price_pence, vat, valid_until, sent_at, sent_by, answered_at, accepted_name, decline_reason";

/** The newest quote on each of these requests. */
export async function latestQuotes(admin: SupabaseClient, requestIds: readonly string[]): Promise<Loaded<Map<string, Quote>>> {
  if (requestIds.length === 0) return { ok: true, data: new Map() };
  const { data, error } = await admin.from(TABLE).select(COLUMNS).in("request_id", requestIds as string[]).order("sent_at", { ascending: false }).limit(requestIds.length * MAX_QUOTES_A_REQUEST);
  if (error) return { ok: false, error };
  // Newest first, so a list cut short only loses old ones.
  const newest = new Map<string, Quote>();
  for (const q of (data ?? []) as Quote[]) if (!newest.has(q.request_id)) newest.set(q.request_id, q);
  return { ok: true, data: newest };
}

/** Accepted ones, newest first, so there is something to invoice from. */
export async function acceptedQuotes(admin: SupabaseClient, since: string): Promise<Loaded<Quote[]>> {
  const { data, error } = await admin.from(TABLE).select(COLUMNS).eq("status", "accepted").gte("answered_at", since).order("answered_at", { ascending: false }).limit(100);
  return error ? { ok: false, error } : { ok: true, data: (data ?? []) as Quote[] };
}

export async function ownQuote(admin: SupabaseClient, owner: string, id: string): Promise<Loaded<Quote | null>> {
  const { data, error } = await admin.from(TABLE).select(COLUMNS).eq("id", id).eq("owner", owner).maybeSingle();
  return error ? { ok: false, error } : { ok: true, data: data as Quote | null };
}

export function forCustomer({ owner: _owner, scan_profile: _profile, sent_by: _by, ...q }: Quote): CustomerQuote {
  return q;
}

/** Takes back a quote nobody has answered. How many there were: one or none. */
export async function withdrawQuote(admin: SupabaseClient, requestId: string): Promise<Loaded<number>> {
  const { data, error } = await admin.from(TABLE).update({ status: "withdrawn", answered_at: new Date().toISOString() }).eq("request_id", requestId).eq("status", "sent").select("id");
  return error ? { ok: false, error } : { ok: true, data: ((data ?? []) as unknown[]).length };
}

export type QuoteInput = Pick<Quote, "reference" | "scan_profile" | "systems" | "includes" | "days" | "price_pence" | "vat" | "valid_until">;

/**
 * Sends a quote in place of any the customer hasn't answered. "answered" when they
 * answered that one as this was sent, and "too_many" past the limit for a request.
 */
export async function sendQuote(admin: SupabaseClient, request: { id: string; owner: string }, input: QuoteInput, sentBy: string): Promise<Loaded<Quote | "answered" | "too_many">> {
  const before = await admin.from(TABLE).select("id, status").eq("request_id", request.id);
  if (before.error) return { ok: false, error: before.error };
  const earlier = (before.data ?? []) as Array<Pick<Quote, "id" | "status">>;
  if (earlier.length >= MAX_QUOTES_A_REQUEST) return { ok: true, data: "too_many" };
  const waiting = earlier.find((q) => q.status === "sent");
  if (waiting) {
    const back = await withdrawQuote(admin, request.id);
    if (!back.ok) return back;
    if (back.data === 0) return { ok: true, data: "answered" };
  }
  const { data, error } = await admin.from(TABLE).insert({ ...input, request_id: request.id, owner: request.owner, status: "sent", sent_by: sentBy, sent_at: new Date().toISOString(), answered_at: null, accepted_name: null, decline_reason: "" }).select(COLUMNS).single();
  if (!error) return { ok: true, data: data as Quote };
  // The customer keeps the quote they had.
  if (waiting) {
    const restored = await admin.from(TABLE).update({ status: "sent", answered_at: null }).eq("id", waiting.id).eq("status", "withdrawn");
    if (restored.error) console.error("[engagement-quotes] could not put the earlier quote back:", restored.error.message);
  }
  return { ok: false, error };
}

/** The owner's answer. Null when it was answered, taken back or ran out first. */
export async function answerQuote(
  admin: SupabaseClient,
  { owner, id, by }: { owner: string; id: string; by: string },
  answer: { status: "accepted"; accepted_name: string } | { status: "declined"; decline_reason: string },
  now = new Date(),
): Promise<Loaded<Quote | null>> {
  let q = admin.from(TABLE).update({ ...answer, answered_at: now.toISOString(), answered_by: by }).eq("id", id).eq("owner", owner).eq("status", "sent");
  // Saying no to one that ran out is still worth hearing.
  if (answer.status === "accepted") q = q.gte("valid_until", now.toISOString().slice(0, 10));
  const { data, error } = await q.select(COLUMNS).maybeSingle();
  return error ? { ok: false, error } : { ok: true, data: data as Quote | null };
}

/** Undoes an acceptance that couldn't be booked. */
export async function reopenQuote(admin: SupabaseClient, id: string): Promise<boolean> {
  const { data, error } = await admin.from(TABLE).update({ status: "sent", answered_at: null, answered_by: null, accepted_name: null }).eq("id", id).eq("status", "accepted").select("id").maybeSingle();
  if (error) console.error("[engagement-quotes] could not reopen a quote:", error.message);
  return !error && Boolean(data);
}

const longDay = (iso: string) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

/** One page to pass to whoever holds the budget. */
export function renderQuoteHtml(quote: CustomerQuote, organisation: string, now = new Date()): string {
  const e = escapeHtml;
  const state =
    quote.status === "accepted"
      ? `Accepted by ${quote.accepted_name} on ${longDay(quote.answered_at!)}.`
      : quote.status === "declined"
        ? "You turned this quote down."
        : hasRunOut(quote, now)
          ? `This quote ran out on ${longDay(quote.valid_until)}. Ask us for a new one.`
          : `You can accept it until the end of ${longDay(quote.valid_until)}, on your testing page.`;
  const rows: Array<[string, string]> = [
    ["For", e(organisation)],
    ["Reference", e(quote.reference)],
    ["Systems", quote.systems.map(e).join("<br>")],
    ["What's included", e(quote.includes).replace(/\r?\n/g, "<br>")],
    ["Time", e(daysText(quote.days))],
    ["Price", `<b>${e(priceText(quote))}</b>`],
  ];
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>Security testing quote ${e(quote.reference)}</title>
<style>
  body { font-family: Arial, Helvetica, sans-serif; color: ${REPORT_TEXT}; font-size: 12px; line-height: 1.5; }
  h1 { font-size: 22px; margin: 0 0 12px; color: #0b3d5b; }
  .brand { font-size: 12px; font-weight: bold; color: ${REPORT_MUTED}; margin-bottom: 6px; }
  .muted { color: ${REPORT_MUTED}; }
  table { width: 100%; margin: 14px 0; } th, td { text-align: left; padding: 6px; border-bottom: 1px solid #e4e9ee; vertical-align: top; }
  th { width: 150px; color: ${REPORT_MUTED}; }
</style></head>
<body>
  <div class="brand">Hebrides Cyber</div>
  <h1>Quote for security testing</h1>
  <p class="muted">Sent ${e(longDay(quote.sent_at))}</p>
  <table><tbody>${rows.map(([k, v]) => `<tr><th>${e(k)}</th><td>${v}</td></tr>`).join("")}</tbody></table>
  <p><b>${e(state)}</b></p>
  <p>${e(WHAT_ACCEPTING_MEANS)}</p>
</body></html>`;
}
