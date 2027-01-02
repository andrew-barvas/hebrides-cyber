// Queued, signed webhook delivery (docs/THREAT-WATCH.md §7.3), for every event
// but scan.completed, which webhooks.ts sends as the scan finishes. One that
// didn't get through there is kept here (keepScanCompleted) and tried again.
// A whole report can be bigger than a row may be, so that row holds the scan's
// id, and the report is read when it is sent.
//
// - enqueueWebhookEvent() writes one webhook_deliveries row per subscribed,
//   enabled webhook. (webhook_id, event_id) is unique and the insert ignores
//   duplicates, so an event re-sent by a re-run is never queued twice.
// - deliverDueWebhooks() claims due rows (claim_webhook_deliveries, FOR UPDATE
//   SKIP LOCKED) and POSTs each with the existing hc-signature plus
//   hc-delivery-id (the row) and hc-event-id (the event, the same for every
//   attempt and endpoint), so a receiver can dedupe. A failure is retried at
//   1 minute, 5 minutes, 30 minutes, 2 hours and 12 hours (at the worker's
//   next run after that time), then the row is marked dead. The webhook's
//   20-consecutive-failures auto-disable is unchanged.
// - redeliverWebhook() puts one of the owner's rows back in the queue.
import { createHash } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import { saveForSure } from "./saveForSure";
import { loadScanReport } from "./scanReportLoader";
import { DISABLE_AFTER_FAILURES, recordWebhookFailure, recordWebhookSuccess } from "./webhookHealth";
import { sendWebhook, type AttemptResult, type FetchLike } from "./webhookSend";
import { buildSignatureHeader } from "./webhookSignature";

export { DELIVERY_TIMEOUT_MS, type AttemptResult, type FetchLike } from "./webhookSend";
export { DISABLE_AFTER_FAILURES };

export const BACKOFF_MINUTES = [1, 5, 30, 120, 720] as const;
/** The first attempt plus one per backoff step. */
export const MAX_ATTEMPTS = BACKOFF_MINUTES.length + 1;
export const DELIVERY_RETENTION_DAYS = 30;

/** A stable event id from what the event is about, so a re-run produces the same id. */
export function eventIdFor(seed: string): string {
  return `evt_${createHash("sha256").update(seed).digest("hex").slice(0, 32)}`;
}

/** When to try again after `attempt` attempts have failed, or null when it's the last. */
export function nextAttemptAt(attempt: number, now: Date): string | null {
  const minutes = BACKOFF_MINUTES[attempt - 1];
  return minutes === undefined ? null : new Date(now.getTime() + minutes * 60_000).toISOString();
}

export type QueuedEvent = { id: string; type: string; body: Record<string, unknown> };

export type EnqueueOutcome = { queued: number; error: string | null };

/** Queues one event for every enabled webhook of the owner subscribed to its type. */
export async function enqueueWebhookEvent(supabase: SupabaseClient, ownerId: string, event: QueuedEvent): Promise<EnqueueOutcome> {
  const { data: hooks, error } = await supabase.from("webhooks").select("id, events, disabled_at").eq("owner", ownerId).is("disabled_at", null);
  if (error) return { queued: 0, error: `could not read webhooks: ${error.message}` };
  const subscribed = ((hooks ?? []) as Array<{ id: string; events: string[] | null }>).filter((h) => Array.isArray(h.events) && h.events.includes(event.type));
  if (subscribed.length === 0) return { queued: 0, error: null };
  const rows = subscribed.map((h) => ({ owner: ownerId, webhook_id: h.id, event_id: event.id, event_type: event.type, payload: event.body }));
  const { error: insertError } = await supabase.from("webhook_deliveries").upsert(rows, { onConflict: "webhook_id,event_id", ignoreDuplicates: true });
  if (insertError) return { queued: 0, error: `could not queue ${event.type}: ${insertError.message}` };
  return { queued: rows.length, error: null };
}

/** Queues a scan.completed that two attempts couldn't deliver. Never throws: a webhook never fails a scan. */
export async function keepScanCompleted(
  supabase: SupabaseClient,
  kept: { id: string; owner: string; webhookId: string; eventId: string; scanId: string; result: AttemptResult },
  now: Date = new Date()
): Promise<void> {
  try {
    await saveForSure("a webhook delivery", () =>
      supabase.from("webhook_deliveries").upsert(
        {
          id: kept.id,
          owner: kept.owner,
          webhook_id: kept.webhookId,
          event_id: kept.eventId,
          event_type: "scan.completed",
          payload: { event: "scan.completed", data: { scan_id: kept.scanId } },
          attempt: 1,
          next_attempt_at: nextAttemptAt(1, now),
          response_code: kept.result.responseCode,
          error: kept.result.error,
          duration_ms: kept.result.durationMs,
        },
        { onConflict: "webhook_id,event_id", ignoreDuplicates: true }
      )
    );
  } catch {
    console.error(`[webhooks] could not keep scan.completed for webhook ${kept.webhookId} to send later`);
  }
}

type Payload = { ok: true; payload: Record<string, unknown> } | { ok: false; gone: boolean };

/** What to send. `gone`: the scan was deleted, so there is nothing left to tell. */
async function payloadOf(supabase: SupabaseClient, row: DeliveryRow): Promise<Payload> {
  if (row.event_type !== "scan.completed") return { ok: true, payload: row.payload };
  try {
    const loaded = await loadScanReport(supabase, row.owner, String((row.payload.data as { scan_id?: unknown } | undefined)?.scan_id));
    return loaded.ok ? { ok: true, payload: { ...row.payload, data: loaded.report } } : { ok: false, gone: loaded.status !== 500 };
  } catch {
    return { ok: false, gone: false };
  }
}

export type DeliveryRow = {
  id: string;
  owner: string;
  webhook_id: string;
  event_id: string;
  event_type: string;
  payload: Record<string, unknown>;
  attempt: number;
};

type HookRow = { id: string; name: string | null; url: string; secret: string; failure_count: number; disabled_at: string | null };

/** The exact bytes sent: the stored body with this attempt's time. */
export function deliveryBody(row: Pick<DeliveryRow, "payload">, sentAt: string): string {
  return JSON.stringify({ ...row.payload, sent_at: sentAt });
}

export function deliveryHeaders(row: Pick<DeliveryRow, "id" | "event_id" | "event_type">, secret: string, body: string, timestampSeconds: number): Record<string, string> {
  return {
    "content-type": "application/json",
    "hc-signature": buildSignatureHeader(secret, body, timestampSeconds),
    "hc-delivery-id": row.id,
    "hc-event-id": row.event_id,
    "hc-event": row.event_type,
  };
}

export type DeliverySummary = { claimed: number; succeeded: number; retrying: number; dead: number; deadIds: Array<{ id: string; owner: string }>; errors: string[] };

export type DeliverOptions = { now?: () => Date; worker?: string; limit?: number; fetchImpl?: FetchLike };

/** Claims and sends due deliveries. Never throws; a failed send is data on the row. */
export async function deliverDueWebhooks(supabase: SupabaseClient, opts: DeliverOptions = {}): Promise<DeliverySummary> {
  const nowFn = opts.now ?? (() => new Date());
  const out: DeliverySummary = { claimed: 0, succeeded: 0, retrying: 0, dead: 0, deadIds: [], errors: [] };
  const { data, error } = await supabase.rpc("claim_webhook_deliveries", { p_worker: opts.worker ?? "worker", p_limit: opts.limit ?? 50 });
  if (error) {
    out.errors.push(`could not claim deliveries: ${error.message}`);
    return out;
  }
  const rows = (data ?? []) as DeliveryRow[];
  out.claimed = rows.length;
  if (rows.length === 0) return out;

  const hookIds = [...new Set(rows.map((r) => r.webhook_id))];
  const { data: hookData, error: hookError } = await supabase.from("webhooks").select("id, name, url, secret, failure_count, disabled_at").in("id", hookIds);
  if (hookError) {
    out.errors.push(`could not read webhooks: ${hookError.message}`);
    // Put them back for the next run rather than leaving them claimed.
    await supabase.from("webhook_deliveries").update({ status: "pending", claimed_at: null, claimed_by: null }).in("id", rows.map((r) => r.id));
    return out;
  }
  const hooks = new Map(((hookData ?? []) as HookRow[]).map((h) => [h.id, h]));

  for (const row of rows) {
    const hook = hooks.get(row.webhook_id);
    const now = nowFn();
    const attemptNo = row.attempt + 1;
    let result: AttemptResult;
    // The endpoint is only counted as failing when we tried it.
    let tried = true;
    let gone = false;
    if (!hook || hook.disabled_at) {
      result = { ok: false, responseCode: null, error: "The webhook is disabled.", durationMs: 0 };
    } else {
      const content = await payloadOf(supabase, row);
      if (content.ok) {
        const body = deliveryBody(content, now.toISOString());
        result = await sendWebhook(hook.url, deliveryHeaders(row, hook.secret, body, Math.floor(now.getTime() / 1000)), body, opts.fetchImpl);
      } else {
        tried = false;
        gone = content.gone;
        result = { ok: false, responseCode: null, error: gone ? "This scan is no longer here." : "We couldn't read the scan's report.", durationMs: 0 };
        if (!gone) out.errors.push(`delivery ${row.id}: could not read the scan's report`);
      }
    }

    const base = { attempt: attemptNo, response_code: result.responseCode, error: result.error, duration_ms: result.durationMs, claimed_at: null, claimed_by: null };
    let patch: Record<string, unknown>;
    if (result.ok) {
      patch = { ...base, status: "succeeded", delivered_at: now.toISOString() };
      out.succeeded++;
    } else {
      // A disabled webhook won't come back on its own: no point retrying.
      const next = !hook || hook.disabled_at || gone ? null : nextAttemptAt(attemptNo, now);
      if (next) {
        patch = { ...base, status: "pending", next_attempt_at: next };
        out.retrying++;
      } else {
        patch = { ...base, status: "dead" };
        out.dead++;
        out.deadIds.push({ id: row.id, owner: row.owner });
      }
    }
    const { error: updateError } = await supabase.from("webhook_deliveries").update(patch).eq("id", row.id);
    if (updateError) out.errors.push(`delivery ${row.id}: could not record the attempt: ${updateError.message}`);

    if (hook && !hook.disabled_at && tried) {
      if (result.ok) {
        hook.failure_count = 0;
        await recordWebhookSuccess(supabase, hook.id, now);
      } else {
        const after = await recordWebhookFailure(supabase, { ...hook, owner: row.owner }, result.error ?? "Failed", now);
        hook.failure_count = after.failureCount;
        hook.disabled_at = after.disabledAt;
      }
    }
  }
  return out;
}

export type RedeliverResult = { ok: true } | { ok: false; status: 404 | 409 | 500; error: string };

/** Puts one of the owner's deliveries back in the queue for an immediate attempt, keeping its ids. */
export async function redeliverWebhook(supabase: SupabaseClient, ownerId: string, deliveryId: string, now: Date = new Date()): Promise<RedeliverResult> {
  const { data, error } = await supabase.from("webhook_deliveries").select("id, status").eq("id", deliveryId).eq("owner", ownerId).maybeSingle();
  if (error) return { ok: false, status: 500, error: error.message };
  if (!data) return { ok: false, status: 404, error: "Delivery not found" };
  if ((data as { status: string }).status === "delivering") return { ok: false, status: 409, error: "This delivery is being sent right now." };
  const { error: updateError } = await supabase
    .from("webhook_deliveries")
    .update({ status: "pending", attempt: 0, next_attempt_at: now.toISOString(), redelivered_at: now.toISOString(), error: null, response_code: null })
    .eq("id", deliveryId)
    .eq("owner", ownerId);
  if (updateError) return { ok: false, status: 500, error: updateError.message };
  return { ok: true };
}

/** Deletes deliveries older than the retention window (§10.6). */
export async function deleteOldDeliveries(supabase: SupabaseClient, now: Date = new Date()): Promise<{ deleted: number; error: string | null }> {
  const cutoff = new Date(now.getTime() - DELIVERY_RETENTION_DAYS * 24 * 60 * 60 * 1000).toISOString();
  const { data, error } = await supabase.from("webhook_deliveries").delete().lt("created_at", cutoff).neq("status", "delivering").select("id");
  if (error) return { deleted: 0, error: error.message };
  return { deleted: (data ?? []).length, error: null };
}
