// Following part of the public threat list by email, without an account
// (migration 162). The searches people save when signed in are in
// threatSearches.ts, and both send the same way.
//
//   - Nothing is sent but one confirmation until the person presses the button
//     its link leads to. A link alone does nothing: mail filters open links.
//   - The answer to "follow this" is the same whether or not the address is
//     known, so the form can't be used to find out who follows what.
//   - The link's token is the only key. It starts and stops the emails.
//   - One email a day at most to an address, and MAX_EMAILS_A_DAY in all, so
//     followers can't use up the sending allowance that alerts need. The ones
//     who have waited longest go first, and nothing is lost by waiting.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { escapeHtml, sendEmail } from "../email";
import { readAllRows } from "../pagedRead";
import { forPublicLog } from "../publicLog";
import { loadPublicItems } from "./publicItems";
import { EMAIL_EVERY_MS, freshFor, keysOf, matching, searchEmail, SEEN_MAX, sendOnce, type Found, type Load } from "./threatSearches";
import { describeSearch, savedQuery } from "./threatSearchText";

export const MAX_FOLLOWS = 10;
export const MAX_EMAILS_A_DAY = 40;
export const UNCONFIRMED_DAYS = 7;
const DAY_MS = 86_400_000;
const siteUrlOf = (given?: string) => given ?? process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

/** The token goes after the "#", which browsers never send, so it stays out of server logs. */
const pageLink = (siteUrl: string, action: "confirm" | "stop", token: string) => `${siteUrl}/threats/follow#${action}=${token}`;

export function confirmEmail(query: string, token: string, siteUrl: string): { subject: string; html: string } {
  return {
    subject: "Confirm the threat emails you asked for",
    html:
      `<p>Someone, we hope you, asked us to email this address when our public threat list has something new for:</p><p><strong>${escapeHtml(describeSearch(query))}</strong></p>` +
      `<p><a href="${escapeHtml(pageLink(siteUrl, "confirm", token))}">Start the emails</a></p>` +
      `<p style="color:#666;font-size:12px">We send one a day at most, and you can stop them at any time. If this wasn&#39;t you, ignore this email: we won&#39;t send any, and we delete the request after ${UNCONFIRMED_DAYS} days.</p>`,
  };
}

type Row = { id: string; email: string; query: string; token: string; seen: string[]; confirmed_at: string | null; emailed_at: string | null; created_at: string };
export type FollowResult = "ok" | "empty" | "off";
type Options = { load?: Load; now?: Date; sendEmail?: typeof sendEmail; siteUrl?: string };

/** Sends the confirmation, or nothing when there is nothing to confirm. `ok` either way. */
export async function requestFollow(supabase: SupabaseClient, address: string, asked: string, opts: Options = {}): Promise<FollowResult> {
  const query = savedQuery(asked);
  if (!query) return "empty";
  const email = address.trim().toLowerCase();
  const now = opts.now ?? new Date();
  const items = await (opts.load ?? loadPublicItems)(supabase);
  if (!items.ok) throw new Error(items.error);
  if (!items.value) return "off";

  const { data, error } = await supabase.from("threat_follows").select("query, token, confirmed_at").eq("email", email);
  if (error) throw new Error(error.message);
  const mine = (data ?? []) as Array<Pick<Row, "query" | "token" | "confirmed_at">>;
  const existing = mine.find((f) => f.query === query);
  if (existing?.confirmed_at || (!existing && mine.length >= MAX_FOLLOWS)) return "ok";

  let token = existing?.token;
  if (!token) {
    const seen = [...new Set(keysOf(matching(items.value, query, now)))].slice(-SEEN_MAX);
    const { data: added, error: addError } = await supabase.from("threat_follows").insert({ email, query, seen }).select("token").single();
    // Asked for twice at once: the other request sends it.
    if (addError?.code === "23505") return "ok";
    if (addError || !added) throw new Error(addError?.message ?? "nothing was saved");
    token = (added as { token: string }).token;
  }
  const sent = await (opts.sendEmail ?? sendEmail)({ to: email, ...confirmEmail(query, token, siteUrlOf(opts.siteUrl)) });
  if (!sent.ok) throw new Error("the confirmation was not sent");
  return "ok";
}

/** What is now being followed, or null when the link has expired or was stopped. */
export async function confirmFollow(supabase: SupabaseClient, token: string, now = new Date()): Promise<string | null> {
  const { data, error } = await supabase.from("threat_follows").select("id, query, confirmed_at").eq("token", token).maybeSingle();
  if (error) throw new Error(error.message);
  const row = data as Pick<Row, "id" | "query" | "confirmed_at"> | null;
  if (!row) return null;
  if (!row.confirmed_at) {
    const { error: updateError } = await supabase.from("threat_follows").update({ confirmed_at: now.toISOString() }).eq("id", row.id);
    if (updateError) throw new Error(updateError.message);
  }
  return row.query;
}

/** Deletes it, or everything the address follows. Stopping what is already stopped is fine. */
export async function stopFollow(supabase: SupabaseClient, token: string, all: boolean): Promise<void> {
  let email: string | null = null;
  if (all) {
    const { data, error } = await supabase.from("threat_follows").select("email").eq("token", token).maybeSingle();
    if (error) throw new Error(error.message);
    email = (data as { email: string } | null)?.email ?? null;
    if (!email) return;
  }
  const { error } = await (email ? supabase.from("threat_follows").delete().eq("email", email) : supabase.from("threat_follows").delete().eq("token", token));
  if (error) throw new Error(error.message);
}

export type FollowSummary = { skipped: string | null; following: number; due: number; emailsSent: number; waiting: number; expired: number; errors: string[] };

export async function runThreatFollows(supabase: SupabaseClient, opts: Options & { dryRun?: boolean } = {}): Promise<FollowSummary> {
  const now = opts.now ?? new Date();
  const siteUrl = siteUrlOf(opts.siteUrl);
  const out: FollowSummary = { skipped: null, following: 0, due: 0, emailsSent: 0, waiting: 0, expired: 0, errors: [] };

  if (!opts.dryRun) {
    const { data, error } = await supabase.from("threat_follows").delete().is("confirmed_at", null).lt("created_at", new Date(now.getTime() - UNCONFIRMED_DAYS * DAY_MS).toISOString()).select("id");
    if (error && isMissingSchemaError(error)) return { ...out, skipped: "migration 162 is not applied" };
    if (error) out.errors.push(`Could not delete requests nobody confirmed: ${error.message}`);
    out.expired = (data ?? []).length;
  }
  const read = await readAllRows<Row>(() => supabase.from("threat_follows").select("id, email, query, token, seen, confirmed_at, emailed_at, created_at"));
  if (!read.ok) return isMissingSchemaError(read.error) ? { ...out, skipped: "migration 162 is not applied" } : { ...out, errors: [...out.errors, `Could not read who follows the list: ${read.error.message}`] };
  const rows = read.rows.filter((r) => r.confirmed_at);
  out.following = rows.length;
  if (rows.length === 0) return out;
  const items = await (opts.load ?? loadPublicItems)(supabase);
  if (!items.ok) return { ...out, errors: [...out.errors, `Could not read the threat list: ${items.error}`] };
  if (!items.value) return { ...out, skipped: "the public threat list is switched off" };

  const by = new Map<string, Row[]>();
  for (const r of rows) by.set(r.email, [...(by.get(r.email) ?? []), r]);
  const lastSent = (rs: Row[]) => Math.max(0, ...rs.map((r) => (r.emailed_at ? Date.parse(r.emailed_at) : 0)));
  let left = MAX_EMAILS_A_DAY - [...by.values()].filter((rs) => now.getTime() - lastSent(rs) < DAY_MS).length;
  for (const [email, mine] of [...by].sort(([, a], [, b]) => lastSent(a) - lastSent(b))) {
    if (now.getTime() - lastSent(mine) < EMAIL_EVERY_MS) continue;
    const found = freshFor(mine, items.value, now);
    if (found.length === 0) continue;
    out.due++;
    if (left <= 0) {
      out.waiting++;
      continue;
    }
    if (opts.dryRun) continue;
    try {
      const sent = await sendOnce(supabase, "threat_follows", found, now, (claimed) => (opts.sendEmail ?? sendEmail)({ to: email, ...followEmail(claimed, siteUrl) }));
      if (sent) {
        out.emailsSent++;
        left--;
      }
    } catch (err) {
      out.errors.push(forPublicLog((err as Error).message));
    }
  }
  return out;
}

/** Every email can be stopped from the email itself, or by the mail app's own button (RFC 8058). */
export function followEmail(found: Found[], siteUrl: string): { subject: string; html: string; headers: Record<string, string> } {
  const token = (f: Found) => (f.row as Row).token;
  const stops = found.map((f) => `<a href="${escapeHtml(pageLink(siteUrl, "stop", token(f)))}">Stop emails for ${escapeHtml(describeSearch(f.row.query))}</a>`).join(" &middot; ");
  return {
    ...searchEmail(found, siteUrl, {
      what: { one: "in what you follow", many: "in what you follow" },
      footer: `You asked for these emails on our threats page. We send one a day at most.<br>${stops}`,
    }),
    headers: { "List-Unsubscribe": `<${siteUrl}/api/threat-follows/stop?token=${token(found[0])}&all=1>`, "List-Unsubscribe-Post": "List-Unsubscribe=One-Click" },
  };
}
