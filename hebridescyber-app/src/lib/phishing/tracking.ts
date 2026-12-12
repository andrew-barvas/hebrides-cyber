// Click tracking without false positives (design §6.3), and send pacing
// (§6.2). Pure.
//
// The lesson page records a click only after a real page load in a browser:
// a small script posts back once the page has rendered. Email security link
// scanners (Safe Links, Google) open links automatically; anything that looks
// like one, runs as an automated browser, or arrives within seconds of the
// email being sent, is recorded as "scanned", never "clicked".

export type UaClass = "desktop" | "mobile" | "scanner" | "unknown";

const SCANNER_RE =
  /bot\b|crawler|spider|headless|phantomjs|slimerjs|python-|curl\/|wget\/|go-http-client|java\/|okhttp|axios\/|node-fetch|undici|libwww|scan|preview|proofpoint|mimecast|barracuda|safelinks|microsoft office|ms-office|outlook-ios-linkpreview|google-safety|googleimageproxy|ymailproxy|facebookexternalhit|slackbot|discordbot|whatsapp|skypeuripreview|bingpreview/i;

export function classifyUserAgent(ua: string | null | undefined): UaClass {
  if (!ua) return "unknown";
  if (SCANNER_RE.test(ua)) return "scanner";
  if (/mobile|iphone|ipad|android/i.test(ua)) return "mobile";
  if (/mozilla\/5\.0/i.test(ua)) return "desktop";
  return "unknown";
}

/** Clicks this soon after sending are almost certainly a filter opening the link. */
export const MIN_HUMAN_DELAY_MS = 10_000;

export type ClickSignal = { ua: string | null | undefined; webdriver: boolean; sentAt: string | null; now: Date };

/** What a lesson-page load counts as. */
export function classifyClick(s: ClickSignal): { type: "clicked" | "scanned"; uaClass: UaClass } {
  const uaClass = classifyUserAgent(s.ua);
  // A browser running our script always sends a user agent.
  if (uaClass === "scanner" || s.webdriver || !s.ua) return { type: "scanned", uaClass: "scanner" };
  if (s.sentAt && s.now.getTime() - new Date(s.sentAt).getTime() < MIN_HUMAN_DELAY_MS) return { type: "scanned", uaClass };
  return { type: "clicked", uaClass };
}

/**
 * When each recipient should be sent, spread across the window so the email
 * doesn't arrive for everyone at once. Deterministic for a campaign (the
 * seed), so re-planning gives the same times.
 */
export function planSendTimes(ids: readonly string[], windowStart: Date, windowEnd: Date, seed: string): Map<string, Date> {
  const out = new Map<string, Date>();
  const start = windowStart.getTime();
  // Leave the last tenth of the window free, so late sends still get read inside it.
  const span = Math.max(0, (windowEnd.getTime() - start) * 0.9);
  const n = ids.length;
  ids.forEach((id, i) => {
    let h = 2166136261;
    for (const ch of `${seed}:${id}`) h = Math.imul(h ^ ch.charCodeAt(0), 16777619) >>> 0;
    const slot = n > 0 ? (i + (h % 1000) / 1000) / n : 0;
    out.set(id, new Date(start + Math.floor(span * slot)));
  });
  return out;
}

/** Per-run send cap, so a provider's rate limit and the customer's mail filters aren't flooded. */
export const MAX_SENDS_PER_RUN = 60;

/** Which pending recipients are due now, earliest first, up to the cap. */
export function dueRecipients<T extends { send_after: string | null; delivery_status: string }>(rows: readonly T[], now: Date, cap = MAX_SENDS_PER_RUN): T[] {
  return rows
    .filter((r) => r.delivery_status === "pending" && r.send_after !== null && new Date(r.send_after).getTime() <= now.getTime())
    .sort((a, b) => new Date(a.send_after as string).getTime() - new Date(b.send_after as string).getTime())
    .slice(0, cap);
}
