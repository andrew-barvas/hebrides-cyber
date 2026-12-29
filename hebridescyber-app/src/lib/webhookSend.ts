// One attempt at one webhook, for the inline scan.completed (webhooks.ts), the
// queue (webhookQueue.ts) and the test button. Every delivery passes through
// here, so this is where the address is checked: DNS can be pointed somewhere
// private long after the webhook was added.
import { validateNoSsrf } from "./ownership";
import { publicFetch } from "./publicNetwork";
import { forChat } from "./webhookChat";

export const DELIVERY_TIMEOUT_MS = 8_000;

/** `refused`: we wouldn't send it, so trying again changes nothing. */
export type AttemptResult = { ok: boolean; responseCode: number | null; error: string | null; durationMs: number; refused?: true };

export type FetchLike = (url: string, init: RequestInit) => Promise<Response>;

export async function sendWebhook(url: string, headers: Record<string, string>, body: string, fetchImpl: FetchLike = (u, init) => publicFetch(u, init)): Promise<AttemptResult> {
  let chat: string | null;
  try {
    chat = forChat(url, JSON.parse(body) as Record<string, unknown>);
    await validateNoSsrf(url);
  } catch (err) {
    return { ok: false, responseCode: null, error: `Refused: ${(err as Error).message}`.slice(0, 500), durationMs: 0, refused: true };
  }
  const started = Date.now();
  try {
    const res = await fetchImpl(url, {
      method: "POST",
      headers: chat === null ? headers : { "content-type": "application/json" },
      body: chat ?? body,
      // Only this address was checked, not where it might redirect.
      redirect: "manual",
      signal: AbortSignal.timeout(DELIVERY_TIMEOUT_MS),
    });
    const durationMs = Date.now() - started;
    return res.ok ? { ok: true, responseCode: res.status, error: null, durationMs } : { ok: false, responseCode: res.status, error: `HTTP ${res.status}`, durationMs };
  } catch (err) {
    return { ok: false, responseCode: null, error: (err as Error).name === "TimeoutError" ? "Timed out" : "Could not connect", durationMs: Date.now() - started };
  }
}
