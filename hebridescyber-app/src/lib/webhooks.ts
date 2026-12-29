// Signed webhook delivery — fires when a scan completes, POSTing the same
// report shape GET /api/v1/scans/{id} returns (see src/lib/scanReport.ts) so
// customers see one consistent contract whether they poll or get pushed to.
//
// The job queue that exists (sql/migrations/008_scan_jobs.sql, worked by
// GitHub Actions runners — see scanExecution.ts) is for scheduled/bulk
// scanning, not webhook delivery itself: delivery still happens inline, in
// the same process that just finished running the scan, whether that's the
// synchronous dashboard path or a queue worker. That rules out the
// multi-hour backoff schedule a dedicated delivery queue would allow: one
// immediate attempt, one quick retry, then give up and record the failure.
// The caller already waited for the whole scan to run: a few more seconds
// for webhook fan-out is acceptable, an unbounded retry loop blocking the
// response is not.
import { createHmac, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { readForSure } from "./saveForSure";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { ScanReport } from "./scanReport";
import { recordWebhookFailure, recordWebhookSuccess } from "./webhookHealth";
import { sendWebhook } from "./webhookSend";
import { forPublicLog } from "./publicLog";

const SECRET_BYTES = 24;
const RETRY_DELAY_MS = 2_000;

export function generateWebhookSecret(): string {
  return `whsec_${randomBytes(SECRET_BYTES).toString("base64url")}`;
}

export function signPayload(secret: string, body: string, timestampSeconds: number): string {
  return createHmac("sha256", secret).update(`${timestampSeconds}.${body}`).digest("hex");
}

export function buildSignatureHeader(secret: string, body: string, timestampSeconds: number): string {
  return `t=${timestampSeconds},v1=${signPayload(secret, body, timestampSeconds)}`;
}

/**
 * Verifies a `hc-signature` header against a raw body. Not called by any
 * production code path here — this project only sends webhooks, it doesn't
 * receive any — but it exists so the verification example in docs/API.md is
 * an actual tested implementation rather than untested pseudocode, and so a
 * future receiving endpoint (if this product ever consumes its own webhooks)
 * has a correct implementation to start from.
 */
export function verifySignatureHeader(
  secret: string,
  body: string,
  header: string,
  toleranceSeconds = 300
): boolean {
  const match = /^t=(\d+),v1=([0-9a-f]+)$/.exec(header);
  if (!match) return false;
  const [, tsStr, providedSig] = match;
  const timestamp = Number(tsStr);
  if (!Number.isFinite(timestamp) || Math.abs(Date.now() / 1000 - timestamp) > toleranceSeconds) return false;

  const expected = signPayload(secret, body, timestamp);
  const a = Buffer.from(expected);
  const b = Buffer.from(providedSig);
  return a.length === b.length && timingSafeEqual(a, b);
}

export type WebhookRow = {
  id: string;
  name?: string | null;
  url: string;
  secret: string;
  failure_count: number;
  /** Subscribed events (migration 094); absent before it, meaning scan.completed only. */
  events?: string[] | null;
};

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Delivers to one webhook: one attempt, one retry on failure, then records
 * the outcome. Never throws: a delivery failure is data (webhookHealth.ts),
 * not an exception the caller needs to handle.
 */
async function deliverOne(supabaseAdmin: SupabaseClient, ownerId: string, webhook: WebhookRow, body: string, eventId: string): Promise<void> {
  // The same identifying headers the queued events carry (webhookQueue.ts):
  // hc-delivery-id per endpoint, hc-event-id per event.
  const headers = {
    "content-type": "application/json",
    "hc-signature": buildSignatureHeader(webhook.secret, body, Math.floor(Date.now() / 1000)),
    "hc-delivery-id": randomUUID(),
    "hc-event-id": eventId,
    "hc-event": "scan.completed",
  };
  let result = await sendWebhook(webhook.url, headers, body);
  if (!result.ok && !result.refused) {
    await sleep(RETRY_DELAY_MS);
    result = await sendWebhook(webhook.url, headers, body);
  }
  if (result.ok) return recordWebhookSuccess(supabaseAdmin, webhook.id);
  if (result.refused) console.error(`[webhooks] refusing to deliver to webhook ${webhook.id}:`, forPublicLog(result.error ?? ""));
  await recordWebhookFailure(supabaseAdmin, { ...webhook, owner: ownerId }, result.error ?? "Failed");
}

/**
 * Looks up the owner's active webhooks and delivers the scan-completed event
 * to all of them in parallel. Call this after a scan's status is already
 * 'completed' and its scan_results row is already written — the report this
 * sends IS that row, so calling it earlier would send incomplete data.
 *
 * Swallows all errors internally (including the initial webhooks lookup) —
 * webhook delivery must never be able to fail the scan request that triggered
 * it. Call this without awaiting if the caller doesn't want to add the
 * delivery time to its own response latency; awaiting it is also safe.
 */
export async function dispatchScanCompletedWebhooks(
  supabaseAdmin: SupabaseClient,
  ownerId: string,
  report: ScanReport
): Promise<void> {
  try {
    const webhooks = await readForSure("the webhooks", () => supabaseAdmin.from("webhooks").select("*").eq("owner", ownerId).is("disabled_at", null));

    // A webhook subscribed only to Threat Watch events doesn't get this one.
    const subscribed = ((webhooks ?? []) as WebhookRow[]).filter((w) => !Array.isArray(w.events) || w.events.includes("scan.completed"));
    if (subscribed.length === 0) return;

    const body = JSON.stringify({
      event: "scan.completed",
      sent_at: new Date().toISOString(),
      data: report,
    });

    const eventId = `evt_${createHmac("sha256", "scan.completed").update(report.scan_id).digest("hex").slice(0, 32)}`;
    await Promise.allSettled(subscribed.map((webhook) => deliverOne(supabaseAdmin, ownerId, webhook, body, eventId)));
  } catch (err) {
    console.error("[webhooks] dispatch failed:", (err as Error).message);
  }
}
