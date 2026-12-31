// Searches of the public threat list that people asked to be told about
// (migration 142), by email or in a channel (threatSearchChannels.ts). Runs after each update of the list
// (src/scripts/send-threat-search-emails.ts).
//
//   - One email a day at most, covering all of a person's searches.
//   - `seen` is what a search has listed before, so each entry is sent once. It
//     starts as everything the search finds when it is saved.
//   - What is about to be sent is recorded first, and put back if the send
//     fails: a database fault must not repeat the same email every few hours.
//   - It says what was published. It knows nothing about what the person runs,
//     and the email says so.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { escapeHtml, sendEmail } from "../email";
import { readAllRows } from "../pagedRead";
import { forPublicLog } from "../publicLog";
import type { AdvisoriesResult } from "./publicAdvisories";
import { loadPublicItems } from "./publicItems";
import { channelsOf, type ChatSenders } from "./threatSearchChannels";
import { describeSearch, DESTINATION_NAMES, filterOf, savedQuery, type SavedSearch, type SearchDestination } from "./threatSearchText";
import { filterItems, type ListItem } from "./vulnFilter";
import { recordNotice } from "../notices";

export const MAX_SEARCHES = 10;
/** A little under a day, so a daily email doesn't slip later each time. */
export const EMAIL_EVERY_MS = 20 * 3_600_000;
const LISTED = 10;
/** The list holds 60 days, so the oldest of these are long gone from it. */
export const SEEN_MAX = 3000;

export type Load = (supabase: SupabaseClient) => Promise<AdvisoriesResult<ListItem[] | null>>;
/** What sending needs to know about a search, whoever it belongs to. */
export type Sendable = Pick<SavedSearch, "id" | "query"> & { seen: string[]; emailed_at: string | null };
type Row = Sendable & { owner: string; send_to: SearchDestination };

/** Near spellings are for someone looking at the page, who can see they're only close. */
export function matching(items: ListItem[], query: string, now: Date): ListItem[] {
  const { items: found, close } = filterItems(items, filterOf(query), now.toISOString().slice(0, 10));
  return close ? [] : found;
}
export const keysOf = (items: ListItem[]) => items.flatMap((i) => [i.key, ...i.cves]);

export async function listSearches(supabase: SupabaseClient, owner: string): Promise<SavedSearch[]> {
  const { data, error } = await supabase.from("threat_searches").select("id, query, send_to").eq("owner", owner).order("created_at", { ascending: true });
  if (error) throw new Error(error.message);
  return ((data ?? []) as SavedSearch[]).map(({ id, query, send_to }) => ({ id, query, send_to: send_to ?? "email" }));
}

export type AddResult = { status: "ok"; search: SavedSearch; /** Only near spellings match today, and those are never emailed. */ onlyClose: boolean } | { status: "empty" | "exists" | "full" | "off" };

export async function addSearch(supabase: SupabaseClient, owner: string, asked: string, opts: { load?: Load; now?: Date } = {}): Promise<AddResult> {
  const query = savedQuery(asked);
  if (!query) return { status: "empty" };
  const mine = await listSearches(supabase, owner);
  if (mine.some((s) => s.query === query)) return { status: "exists" };
  if (mine.length >= MAX_SEARCHES) return { status: "full" };
  const items = await (opts.load ?? loadPublicItems)(supabase);
  if (!items.ok) throw new Error(items.error);
  if (!items.value) return { status: "off" };
  const now = opts.now ?? new Date();
  const onlyClose = filterItems(items.value, filterOf(query), now.toISOString().slice(0, 10)).close;
  const seen = [...new Set(keysOf(matching(items.value, query, now)))].slice(-SEEN_MAX);
  const { data, error } = await supabase.from("threat_searches").insert({ owner, query, seen, send_to: "email" }).select("id, query").single();
  if (error?.code === "23505") return { status: "exists" };
  if (error || !data) throw new Error(error?.message ?? "nothing was saved");
  const saved = data as SavedSearch;
  return { status: "ok", search: { id: saved.id, query: saved.query, send_to: "email" }, onlyClose };
}

/** False when it isn't this person's, or is already gone. */
export async function removeSearch(supabase: SupabaseClient, owner: string, id: string): Promise<boolean> {
  const { data, error } = await supabase.from("threat_searches").delete().eq("id", id).eq("owner", owner).select("id");
  if (error) throw new Error(error.message);
  return (data ?? []).length > 0;
}

export type Found = { row: Sendable; items: ListItem[] };

/** What is new to each search, leaving out the ones with nothing. */
export function freshFor(rows: Sendable[], items: ListItem[], now: Date): Found[] {
  return rows.flatMap((row): Found[] => {
    const seen = new Set(row.seen);
    const fresh = matching(items, row.query, now).filter((i) => !keysOf([i]).some((k) => seen.has(k)));
    return fresh.length > 0 ? [{ row, items: fresh }] : [];
  });
}

const SAVED = (siteUrl: string) => ({
  what: { one: "matches your saved searches", many: "match your saved searches" },
  footer: `You asked for these emails on our threats page. We send one a day at most. <a href="${escapeHtml(siteUrl)}/threats#saved-searches">Change or stop them</a>.`,
});

/** `footer` is HTML. */
export function searchEmail(found: Found[], siteUrl: string, { what, footer } = SAVED(siteUrl)): { subject: string; html: string } {
  const total = new Set(found.flatMap((f) => f.items.map((i) => i.href))).size;
  const told = new Set<string>();
  const parts = found.flatMap(({ row, items }) => {
    // An entry two searches find is listed under the first.
    const mine = items.filter((i) => !told.has(i.href));
    for (const i of mine) told.add(i.href);
    if (mine.length === 0) return [];
    const link = (path: string, text: string) => `<a href="${escapeHtml(siteUrl + path)}">${escapeHtml(text)}</a>`;
    const lines = mine.slice(0, LISTED).map((i) => `<li>${link(i.href, i.cves.length === 1 ? `${i.product} (${i.cves[0]})` : i.product)}: ${escapeHtml(i.name)}${i.exploited ? ". <strong>Being exploited</strong>" : ""}</li>`);
    const more = mine.length > LISTED ? `<p>${link(`/threats${row.query}`, `and ${mine.length - LISTED} more`)}</p>` : "";
    return [`<h3>${link(`/threats${row.query}`, describeSearch(row.query))}</h3><ul>${lines.join("")}</ul>${more}`];
  });
  return {
    subject: total === 1 ? `1 new threat ${what.one}` : `${total} new threats ${what.many}`,
    html:
      `<p>New on our public threat list since we last wrote:</p>${parts.join("")}` +
      `<p>These are published flaws. We haven&#39;t checked whether you use the software they affect.</p>` +
      `<p style="color:#666;font-size:12px">${footer}</p>`,
  };
}

export type SearchEmailSummary = { skipped: string | null; searches: number; due: number; emailsSent: number; /** To a channel. */ posted: number; /** Refused by the channel: tried again next time, and the account is told by sendTracked. */ notPosted: number; errors: string[] };

export async function runThreatSearches(
  supabase: SupabaseClient,
  opts: { now?: Date; dryRun?: boolean; siteUrl?: string; load?: Load; sendEmail?: typeof sendEmail; channels?: ChatSenders } = {},
): Promise<SearchEmailSummary> {
  const now = opts.now ?? new Date();
  const siteUrl = opts.siteUrl ?? process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  const out: SearchEmailSummary = { skipped: null, searches: 0, due: 0, emailsSent: 0, posted: 0, notPosted: 0, errors: [] };

  const read = await readAllRows<Row>(() => supabase.from("threat_searches").select("id, owner, query, seen, emailed_at, send_to"));
  if (!read.ok) return isMissingSchemaError(read.error) ? { ...out, skipped: "migrations 142 and 201 are not both applied" } : { ...out, errors: [`Could not read the saved searches: ${read.error.message}`] };
  out.searches = read.rows.length;
  if (read.rows.length === 0) return out;
  const items = await (opts.load ?? loadPublicItems)(supabase);
  if (!items.ok) return { ...out, errors: [`Could not read the threat list: ${items.error}`] };
  if (!items.value) return { ...out, skipped: "the public threat list is switched off" };

  const byOwner = new Map<string, Row[]>();
  for (const r of read.rows) byOwner.set(r.owner, [...(byOwner.get(r.owner) ?? []), r]);
  for (const [owner, rows] of byOwner) {
    try {
      const byEmail = rows.filter((r) => (r.send_to ?? "email") === "email");
      const gone = new Set<string>();
      const toChannels = rows.filter((r) => !byEmail.includes(r));
      const waiting = freshFor(toChannels, items.value, now);
      if (waiting.length > 0) {
        const { can, post } = await channelsOf(supabase, owner, siteUrl, opts.channels);
        for (const f of waiting) {
          const row = f.row as Row;
          const to = row.send_to as Exclude<SearchDestination, "email">;
          if (!can[to]) {
            byEmail.push(row);
            gone.add(DESTINATION_NAMES[to]);
            continue;
          }
          out.due++;
          if (opts.dryRun) continue;
          let refused = false;
          try {
            const went = await sendOnce(supabase, "threat_searches", [f], now, async () => {
              try {
                await post(to, { id: row.id, query: row.query, items: f.items });
              } catch (err) {
                refused = true;
                return { ok: false, error: (err as Error).message };
              }
              await recordNotice(supabase, { owner, kind: "threat-search", title: `${f.items.length} new threat${f.items.length === 1 ? "" : "s"} sent to ${DESTINATION_NAMES[to]}: ${describeSearch(row.query)}`, path: `/threats${row.query}` });
              return { ok: true };
            });
            if (went) out.posted++;
          } catch (err) {
            if (!refused) throw err;
            out.notPosted++;
          }
        }
      }
      if (byEmail.some((r) => r.emailed_at && now.getTime() - Date.parse(r.emailed_at) < EMAIL_EVERY_MS)) continue;
      const found = freshFor(byEmail, items.value, now);
      if (found.length === 0) continue;
      out.due++;
      if (opts.dryRun) continue;
      if (await tell(supabase, owner, found, now, siteUrl, opts.sendEmail ?? sendEmail, [...gone])) out.emailsSent++;
    } catch (err) {
      out.errors.push(forPublicLog((err as Error).message));
    }
  }
  return out;
}

/** Whether an email went. False when this person has no address, or another run got there first. */
async function tell(supabase: SupabaseClient, owner: string, found: Found[], now: Date, siteUrl: string, send: typeof sendEmail, gone: string[]): Promise<boolean> {
  const { data: user, error: userError } = await supabase.from("users").select("email").eq("id", owner).maybeSingle();
  if (userError) throw new Error(`could not read who to email: ${userError.message}`);
  const to = (user as { email: string | null } | null)?.email;
  if (!to) return false;
  return sendOnce(supabase, "threat_searches", found, now, async (claimed) => {
    const saved = SAVED(siteUrl);
    const why = gone.map((name) => `${name} isn&#39;t available on your account now, so we&#39;re emailing you instead. `).join("");
    const message = searchEmail(claimed, siteUrl, { ...saved, footer: why + saved.footer });
    const sent = await send({ to, ...message });
    if (sent.ok) await recordNotice(supabase, { owner, kind: "threat-search", title: message.subject, path: "/threats" });
    return sent;
  });
}

/**
 * Records what is about to be sent, sends it, and puts the record back if the
 * send fails. False when another run got there first.
 */
export async function sendOnce(supabase: SupabaseClient, table: "threat_searches" | "threat_follows", found: Found[], now: Date, send: (claimed: Found[]) => Promise<{ ok: boolean; error?: string }>): Promise<boolean> {
  const claimed: Found[] = [];
  const putBack = async () => {
    for (const { row } of claimed) {
      const { error } = await supabase.from(table).update({ seen: row.seen, emailed_at: row.emailed_at }).eq("id", row.id);
      if (error) console.error(`[threatSearches] search ${row.id} won't be sent again, as that couldn't be put back`);
    }
  };
  try {
    for (const f of found) {
      const seen = [...new Set([...f.row.seen, ...keysOf(f.items)])].slice(-SEEN_MAX);
      const update = supabase.from(table).update({ seen, emailed_at: now.toISOString() }).eq("id", f.row.id);
      const { data, error } = await (f.row.emailed_at ? update.eq("emailed_at", f.row.emailed_at) : update.is("emailed_at", null)).select("id");
      // Its answer may be all that was lost, so it is put back like the rest.
      if (error) claimed.push(f);
      if (error) throw new Error(`could not record a search email: ${error.message}`);
      if ((data ?? []).length > 0) claimed.push(f);
    }
    if (claimed.length === 0) return false;
    const sent = await send(claimed);
    if (!sent.ok) throw new Error(`a search email was not sent: ${(sent.error ?? "refused").replace(/\S+@\S+/g, "[address]")}`);
    return true;
  } catch (err) {
    await putBack();
    throw err;
  }
}
