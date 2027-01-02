// Shared Resend-sending helper. Extracted from src/pages/api/contact.ts (the
// only place that sent email before this file existed) so other code —
// scan alert emails (src/lib/scanAlerts.ts) and the monthly digest
// (src/pages/api/send-monthly-digest.ts) — can send email without each
// re-implementing the same fetch-to-Resend plumbing.
//
// Never throws: an email failure must never crash the scan pipeline or a
// cron job that happens to trigger it. Callers get back { ok, error } and
// decide for themselves whether/how to log it.
import { randomUUID } from "node:crypto";

/** A file sent with the email (a scheduled report's PDF). */
export type EmailAttachment = { filename: string; content: Buffer };

export type SendEmailInput = {
  to: string | string[];
  subject: string;
  html: string;
  /** Defaults to the shared sender identity used by the contact form. */
  from?: string;
  attachments?: EmailAttachment[];
  /** Extra mail headers, such as List-Unsubscribe. */
  headers?: Record<string, string>;
  /** Two sends with the same key and content within a day arrive once. Each call has its own unless given. */
  idempotencyKey?: string;
};

export type SendEmailResult = {
  ok: boolean;
  error?: string;
  /** This email will never be accepted as it is, such as to a bad address. */
  refused?: true;
  /** No provider is set up here, so nothing was tried. */
  unconfigured?: true;
};

const DEFAULT_FROM = "Hebrides Cyber <noreply@hebridescyber.co.uk>";

/**
 * Best-effort deliverability recording (migration 056). Only runs when the
 * service-role env is present (so it no-ops in tests and local dev), lazily
 * acquires the client, and swallows everything — a monitoring write must
 * never affect whether the email counts as sent.
 */
async function recordOutcome(to: string | string[], subject: string, result: SendEmailResult): Promise<void> {
  if (!process.env.SUPABASE_URL || !process.env.SUPABASE_SERVICE_ROLE_KEY) return;
  try {
    const { getSupabaseAdmin } = await import("./supabaseAdmin");
    const { recordEmailOutcome } = await import("./emailEvents");
    await recordEmailOutcome(getSupabaseAdmin(), {
      to,
      subject,
      status: result.ok ? "sent" : "failed",
      error: result.error,
    });
  } catch {
    // strictly best-effort
  }
}

const WAITS_MS = [500, 1500];
/** A caller may be a web request, so a slow failure isn't tried again here. */
const RETRY_WITHIN_MS = 8_000;
const MAX_WAIT_MS = 3_000;
/** Resend's names for "not right now" among its 4xx answers. */
const PASSING = new Set(["rate_limit_exceeded", "concurrent_idempotent_requests", "resource_locked"]);
/** About the email itself. 401, 403 and a used-up allowance are about our account, which can be put right. */
const REFUSED = new Set([400, 404, 405, 413, 422]);

/** A blip gets two more tries within a few seconds. The key stops a try that did get through from arriving twice. */
async function sendWithRetries(resendKey: string, body: string, idempotencyKey: string): Promise<SendEmailResult> {
  const started = Date.now();
  for (let i = 0; ; i++) {
    let result: SendEmailResult;
    let wait: number | undefined = WAITS_MS[i];
    try {
      const res = await fetch("https://api.resend.com/emails", {
        method: "POST",
        headers: { Authorization: `Bearer ${resendKey}`, "Content-Type": "application/json", "Idempotency-Key": idempotencyKey },
        body,
        signal: AbortSignal.timeout(10_000),
      });
      if (res.ok) return { ok: true };
      const text = await res.text().catch(() => "");
      result = { ok: false, error: `Resend responded ${res.status}: ${text}`, ...(REFUSED.has(res.status) ? { refused: true as const } : {}) };
      if (res.status < 500 && !PASSING.has(errorName(text))) return result;
      const asked = Number(res.headers.get("retry-after")) * 1000;
      if (wait !== undefined && asked > wait) wait = asked;
    } catch (err) {
      result = { ok: false, error: (err as Error).message };
    }
    if (wait === undefined || wait > MAX_WAIT_MS || Date.now() - started + wait > RETRY_WITHIN_MS) return result;
    await new Promise((resolve) => setTimeout(resolve, wait));
  }
}

function errorName(text: string): string {
  try {
    return String((JSON.parse(text) as { name?: unknown }).name);
  } catch {
    return "";
  }
}

/**
 * Sends one email via Resend (https://resend.com). Set RESEND_API_KEY to
 * enable — resolves to { ok: false } (not a throw) when unset, matching
 * how contact.ts previously skipped sending silently when unconfigured.
 */
export async function sendEmail({ to, subject, html, from = DEFAULT_FROM, attachments, headers, idempotencyKey = randomUUID() }: SendEmailInput): Promise<SendEmailResult> {
  const resendKey = process.env.RESEND_API_KEY;
  // Not a real attempt (no provider configured) — don't record it as a
  // deliverability failure, that would drown real bounces in noise.
  if (!resendKey) return { ok: false, error: "RESEND_API_KEY not configured", unconfigured: true };

  const body = JSON.stringify({
    from,
    to: Array.isArray(to) ? to : [to],
    subject,
    html,
    ...(headers ? { headers } : {}),
    // Resend's JSON API takes attachment bytes base64-encoded.
    ...(attachments?.length
      ? { attachments: attachments.map((a) => ({ filename: a.filename, content: a.content.toString("base64") })) }
      : {}),
  });
  const result = await sendWithRetries(resendKey, body, idempotencyKey);

  await recordOutcome(to, subject, result);
  return result;
}

/** HTML-escaping helper, matching the inline version that lived in contact.ts. */
export function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
