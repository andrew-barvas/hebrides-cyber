// Slack and Teams alerts a channel didn't accept (chat_waiting, migration 220):
// sent again until it does, or for a few days. Without this an alert is lost
// whenever Slack has a bad minute, and the customer isn't told which one.
//
// Only kept when nothing else will send the alert again. A job that alerts again
// on its next run because no channel took it mustn't also leave a copy here.
//
// Run every 10 minutes or so by src/scripts/deliver-webhooks.ts.
import { createHash, randomUUID } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { clearChatFailure, noteChatFailure, type ChatChannel } from "./chatAlertHealth";
import { isMissingSchemaError } from "./dbErrors";
import { postTeams, teamsLine } from "./msTeams";
import { readAllRows } from "./pagedRead";
import { postSlack } from "./slack";

export const KEEP_DAYS = 3;
/** Messages one channel may take in a run, so a long list can't hold up the rest. */
export const MAX_A_RUN = 20;
const MAX_REFUSALS = 3;

const LINK = { slack: "slack_webhook_url", teams: "ms_teams_webhook_url" } as const;
const sender = (channel: ChatChannel) => (channel === "slack" ? postSlack : postTeams);

type Waiting = { id: string; message: object; attempts: number; version: string; created_at: string };
export type ChatWaitingSummary = { sent: number; failing: number; errors: string[] };

/** Logged, never thrown: the alert this follows has already been dealt with. */
async function bestEffort(what: string, run: () => PromiseLike<{ error: { message: string } | null }>): Promise<void> {
  try {
    const { error } = await run();
    if (error) throw new Error(error.message);
  } catch (err) {
    console.error(`[chat-waiting] could not ${what}:`, (err as Error).message);
  }
}

/**
 * Keeps an alert the channel has just refused. `message` is what would have been
 * posted. Two with the same `topic` are about the same thing: only the later is sent.
 */
export function keepChatAlert(db: SupabaseClient, ownerId: string, channel: ChatChannel, message: object, topic?: string): Promise<void> {
  return bestEffort(`keep an alert for ${channel}`, () => {
    const now = Date.now();
    return db.from("chat_waiting").upsert(
      {
        owner: ownerId,
        channel,
        topic: topic ?? `message:${createHash("sha256").update(JSON.stringify(message)).digest("hex")}`,
        message,
        attempts: 1,
        version: randomUUID(),
        created_at: new Date(now).toISOString(),
        expires_at: new Date(now + KEEP_DAYS * 86_400_000).toISOString(),
      },
      { onConflict: "owner,channel,topic" }
    );
  });
}

/** Something newer about this topic has been posted, so what waits is out of date. */
export function dropChatAlert(db: SupabaseClient, ownerId: string, channel: ChatChannel, topic: string): Promise<void> {
  return bestEffort(`drop an old alert for ${channel}`, () => db.from("chat_waiting").delete().eq("owner", ownerId).eq("channel", channel).eq("topic", topic));
}

/** The channel was removed. Returns what went wrong, if anything. */
export async function dropChatAlerts(db: SupabaseClient, ownerId: string, channel: ChatChannel): Promise<string | null> {
  const { error } = await db.from("chat_waiting").delete().eq("owner", ownerId).eq("channel", channel);
  return error && !isMissingSchemaError(error) ? error.message : null;
}

/** The same message, with when it should have arrived at the top. */
export function sentLate(channel: ChatChannel, message: object, firstTried: string): object {
  const at = new Date(firstTried);
  const day = at.toLocaleDateString("en-GB", { timeZone: "Europe/London", day: "numeric", month: "long" });
  const time = at.toLocaleTimeString("en-GB", { timeZone: "Europe/London", hour: "2-digit", minute: "2-digit" });
  const note = `Sent late: first tried on ${day} at ${time} (UK time).`;
  if (channel === "slack") {
    const m = message as { text: string; blocks: object[] };
    return { ...m, text: `${note}\n${m.text}`, blocks: [{ type: "context", elements: [{ type: "mrkdwn", text: note }] }, ...m.blocks] };
  }
  const card = structuredClone(message) as { attachments: Array<{ content: { body: object[] } }> };
  card.attachments[0].content.body.unshift(teamsLine(note, { isSubtle: true }));
  return card;
}

export async function sendWaitingChatAlerts(db: SupabaseClient, now: Date = new Date()): Promise<ChatWaitingSummary> {
  const out: ChatWaitingSummary = { sent: 0, failing: 0, errors: [] };
  const due = await readAllRows<{ id: string; owner: string; channel: ChatChannel }>(() => db.from("chat_waiting").select("id, owner, channel").gt("expires_at", now.toISOString()));
  if (!due.ok) {
    if (!isMissingSchemaError(due.error)) out.errors.push(`chat alerts waiting: ${due.error.message}`);
    return out;
  }
  for (const key of new Set(due.rows.map((r) => `${r.channel} ${r.owner}`))) {
    const [channel, owner] = key.split(" ") as [ChatChannel, string];
    try {
      await sendChannel(db, owner, channel, now, out);
    } catch (err) {
      out.errors.push(`${channel} alerts for ${owner}: ${(err as Error).message}`);
    }
  }
  return out;
}

async function sendChannel(db: SupabaseClient, owner: string, channel: ChatChannel, now: Date, out: ChatWaitingSummary): Promise<void> {
  // The link as it is now: a broken one may have been replaced since.
  const sub = await db.from("subscriptions").select("slack_webhook_url, ms_teams_webhook_url").eq("owner", owner).maybeSingle();
  if (sub.error) throw new Error(sub.error.message);
  const url = (sub.data as Record<string, string | null> | null)?.[LINK[channel]];
  if (!url) {
    const failed = await dropChatAlerts(db, owner, channel);
    if (failed) throw new Error(failed);
    return;
  }
  // Least tried first, so a message the channel will never take can't block the rest.
  const { data, error } = await db.from("chat_waiting").select("id").eq("owner", owner).eq("channel", channel).gt("expires_at", now.toISOString()).order("attempts", { ascending: true }).order("created_at", { ascending: true }).limit(MAX_A_RUN);
  if (error) throw new Error(error.message);
  let sent = 0;
  let refusals = 0;
  for (const { id } of (data ?? []) as Array<{ id: string }>) {
    // Read again just before sending: something newer may have replaced or removed it.
    const fresh = await db.from("chat_waiting").select("id, message, attempts, version, created_at").eq("id", id).maybeSingle();
    if (fresh.error) throw new Error(fresh.error.message);
    const row = fresh.data as Waiting | null;
    if (!row) continue;
    try {
      await sender(channel)(url, sentLate(channel, row.message, row.created_at));
    } catch (err) {
      refusals++;
      console.error(`[chat-waiting] a waiting ${channel} alert wasn't accepted:`, (err as Error).message);
      const tried = await db.from("chat_waiting").update({ attempts: row.attempts + 1 }).eq("id", id).eq("version", row.version);
      if (tried.error) throw new Error(tried.error.message);
      if (refusals >= MAX_REFUSALS) break;
      continue;
    }
    sent++;
    out.sent++;
    const gone = await db.from("chat_waiting").delete().eq("id", id).eq("version", row.version);
    if (gone.error) throw new Error(`an alert that was sent is still waiting: ${gone.error.message}`);
  }
  // One message refused while another gets through isn't a broken channel.
  if (sent > 0) await clearChatFailure(db, owner, channel);
  else if (refusals > 0) {
    out.failing++;
    await noteChatFailure(db, owner, channel);
  }
}

/** Alerts too old to send. */
export async function deleteExpiredChatAlerts(db: SupabaseClient, now: Date = new Date()): Promise<{ deleted: number; error: string | null }> {
  const { count, error } = await db.from("chat_waiting").delete({ count: "exact" }).lt("expires_at", now.toISOString());
  if (error) return { deleted: 0, error: isMissingSchemaError(error) ? null : error.message };
  return { deleted: count ?? 0, error: null };
}
