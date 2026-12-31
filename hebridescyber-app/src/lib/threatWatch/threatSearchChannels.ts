// Sending new threats for a saved search to Slack, Teams or webhooks instead of
// email (migration 194). Pro and up, like the other chat and webhook alerts.
//
//   - A search goes to one place. Email is one a day at most; the rest post
//     after each update of the list, as a channel isn't an inbox.
//   - When the chosen channel has gone, or the plan no longer covers it, the
//     search is emailed and the email says why. Nothing is quietly dropped.
//   - It says what was published, never that the account is affected.
import type { SupabaseClient } from "@supabase/supabase-js";
import { loadOwner } from "../attackSurfaceMonitor";
import { sendTracked } from "../chatAlertHealth";
import { channelsFor } from "../emergingThreatAlerts";
import { sendTeamsNotice } from "../msTeams";
import { planIncludes } from "../planAccess";
import { sendSlackNotice } from "../slack";
import { enqueueWebhookEvent, eventIdFor } from "../webhookQueue";
import { PUBLISHED_EVENT } from "./alertRouting";
import { describeSearch, type SearchChannels, type SearchDestination } from "./threatSearchText";
import type { ListItem } from "./vulnFilter";

const LISTED = 10;
/** A queued event holds 64 KB, so a first post for a wide search is cut. `total` still counts them all. */
const MAX_IN_EVENT = 50;

export type ChatSenders = { slack: typeof sendSlackNotice; teams: typeof sendTeamsNotice };
const REAL: ChatSenders = { slack: sendSlackNotice, teams: sendTeamsNotice };

async function load(supabase: SupabaseClient, ownerId: string) {
  const { owner } = await loadOwner(supabase, ownerId);
  const pro = owner.isAdmin || (owner.status === "active" && planIncludes(owner.plan, "pro"));
  if (!pro) return { owner, can: { pro: false, slack: false, teams: false, webhooks: false } satisfies SearchChannels };
  const { data, error } = await supabase.from("webhooks").select("id, events").eq("owner", ownerId).is("disabled_at", null);
  if (error) throw new Error(`could not read webhooks: ${error.message}`);
  const webhooks = ((data ?? []) as Array<{ events: string[] | null }>).some((h) => h.events?.includes(PUBLISHED_EVENT));
  return { owner, can: { pro: true, ...channelsFor(owner), webhooks } satisfies SearchChannels };
}

/** What this account can send a search to, besides email. */
export const sendingChoices = async (supabase: SupabaseClient, ownerId: string): Promise<SearchChannels> => (await load(supabase, ownerId)).can;

/** `missing`: not this person's, or gone. */
export async function setSearchDestination(supabase: SupabaseClient, ownerId: string, id: string, to: SearchDestination): Promise<"ok" | "missing" | "plan" | "not_connected"> {
  if (to !== "email") {
    const can = await sendingChoices(supabase, ownerId);
    if (!can.pro) return "plan";
    if (!can[to]) return "not_connected";
  }
  const { data, error } = await supabase.from("threat_searches").update({ send_to: to }).eq("id", id).eq("owner", ownerId).select("id");
  if (error) throw new Error(error.message);
  return (data ?? []).length > 0 ? "ok" : "missing";
}

type Post = { id: string; query: string; items: ListItem[] };

/** How to post for one account. Each throws when nothing was delivered. */
export async function channelsOf(supabase: SupabaseClient, ownerId: string, siteUrl: string, senders: ChatSenders = REAL) {
  const { owner, can } = await load(supabase, ownerId);
  const chat = (channel: "slack" | "teams", { query, items }: Post) => {
    const lines = items.slice(0, LISTED).map((i) => `${i.product}${i.cves.length === 1 ? ` (${i.cves[0]})` : ""}: ${i.name}${i.exploited ? ". Being exploited" : ""}`);
    if (items.length > LISTED) lines.push(`and ${items.length - LISTED} more`);
    const title = `${items.length} new threat${items.length === 1 ? "" : "s"}: ${describeSearch(query)}`;
    const url = channel === "slack" ? owner.slackWebhookUrl! : owner.teamsWebhookUrl!;
    return sendTracked(supabase, ownerId, channel, () => senders[channel](url, title, lines, `${siteUrl}/threats${query}`));
  };
  const webhooks = async ({ id, query, items }: Post) => {
    // Named after what it holds, so a repeat isn't queued twice.
    const eventId = eventIdFor(`${PUBLISHED_EVENT}:${id}:${items.map((i) => i.key).sort().join(",")}`);
    const threats = items.slice(0, MAX_IN_EVENT).map((i) => ({ product: i.product, vendor: i.vendor, name: i.name, cves: i.cves.slice(0, 10), exploited: i.exploited, score: i.score, published: i.date, url: siteUrl + i.href }));
    const data = { search: { id, description: describeSearch(query), url: `${siteUrl}/threats${query}` }, total: items.length, threats };
    const { error } = await enqueueWebhookEvent(supabase, ownerId, { id: eventId, type: PUBLISHED_EVENT, body: { id: eventId, event: PUBLISHED_EVENT, created_at: new Date().toISOString(), data } });
    if (error) throw new Error(error);
  };
  return { can, post: (to: Exclude<SearchDestination, "email">, what: Post) => (to === "webhooks" ? webhooks(what) : chat(to, what)) };
}
