// ZAP AJAX Spider integration — JavaScript-aware crawling for SPAs.
//
// The traditional ZAP spider (zap.ts) follows HTML links but misses
// client-side-rendered routes and API calls made by JavaScript. The
// AJAX spider uses a headless browser to discover these. Results are
// merged with the traditional spider's URL list and fed into the
// active scan phase.
//
// What keeps the crawl on the customer's site is ZAP's own rule: with no
// context, scope or subtree option it only lets the browser reach the target's
// host name, and answers anything else itself. The page's .js and .css files
// from other hosts are the exception, as for any visitor. Don't add inScope:
// it swaps that rule for a scope we never set, and ZAP refuses to start.
//
// Requires the same running ZAP daemon as zap.ts. When ZAP_API_URL
// is not set, returns { status: "not_configured" }.

import { outsideGuard } from "../../lib/publicNetwork";
import { refuseIfPaced } from "../../lib/testPace";
import { assertNotHalted, currentHalt } from "../../lib/toolHalt";

const ZAP_AJAX_SPIDER_POLL_MS = 10_000;
const ZAP_AJAX_SPIDER_TIMEOUT_MS = 300_000;
/** Stored with the scan. */
const MAX_URLS = 500;

export type AjaxSpiderResult =
  | { status: "completed"; urls: string[] }
  | { status: "not_configured" }
  | { status: "error"; note: string };

async function zapGet<T>(
  base: string,
  path: string,
  apiKey: string
): Promise<T> {
  const sep = path.includes("?") ? "&" : "?";
  const res = await outsideGuard(() => fetch(
    `${base}${path}${sep}apikey=${encodeURIComponent(apiKey)}`,
    { signal: AbortSignal.timeout(15_000) }
  ));
  if (!res.ok) {
    throw new Error(`ZAP responded ${res.status} for ${path}`);
  }
  return res.json() as Promise<T>;
}

async function zapPost<T>(
  base: string,
  path: string,
  body: Record<string, string>,
  apiKey: string
): Promise<T> {
  const params = new URLSearchParams({ ...body, apikey: apiKey });
  const res = await outsideGuard(() => fetch(`${base}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: params.toString(),
    signal: AbortSignal.timeout(15_000),
  }));
  if (!res.ok) {
    throw new Error(`ZAP responded ${res.status} for ${path}`);
  }
  return res.json() as Promise<T>;
}

export async function runZapAjaxSpider(targetUrl: string): Promise<AjaxSpiderResult> {
  const zapApiUrl = process.env.ZAP_API_URL;
  const zapApiKey = process.env.ZAP_API_KEY ?? "changeme";

  if (!zapApiUrl) {
    return { status: "not_configured" };
  }

  // ZAP crawls from its own service: unless told to stop it carries on after we stop waiting.
  const stop = () => zapPost(zapApiUrl, "/JSON/ajaxSpider/action/stop/", {}, zapApiKey);
  let release: (() => void) | undefined;
  let running = false;

  try {
    assertNotHalted();
    refuseIfPaced("zapAjaxSpider");
    await zapPost(zapApiUrl, "/JSON/ajaxSpider/action/scan/", { url: targetUrl }, zapApiKey);

    running = true;
    release = currentHalt()?.onHalt(stop);

    const deadline = Date.now() + ZAP_AJAX_SPIDER_TIMEOUT_MS;
    while (Date.now() < deadline) {
      assertNotHalted();
      const statusResp = await zapGet<{ status: string }>(
        zapApiUrl,
        "/JSON/ajaxSpider/view/status/",
        zapApiKey
      );
      if (statusResp.status === "stopped") {
        running = false;
        break;
      }
      await new Promise((r) => setTimeout(r, ZAP_AJAX_SPIDER_POLL_MS));
    }

    // Not view/results: that sends whole messages, with no address of their own.
    const { fullResults } = await zapGet<{ fullResults: { inScope: Array<{ url: string }> } }>(
      zapApiUrl,
      "/JSON/ajaxSpider/view/fullResults/",
      zapApiKey
    );

    const host = new URL(targetUrl).hostname;
    const urls = new Set(fullResults.inScope.map((r) => r.url).filter((url) => new URL(url).hostname === host));

    return { status: "completed", urls: [...urls].slice(0, MAX_URLS) };
  } catch (err) {
    return {
      status: "error",
      note: `ZAP AJAX Spider failed: ${(err as Error).message}`,
    };
  } finally {
    release?.();
    // On a halt the controller has already sent the stop.
    if (running && !currentHalt()?.halted) await stop().catch(() => undefined);
  }
}
