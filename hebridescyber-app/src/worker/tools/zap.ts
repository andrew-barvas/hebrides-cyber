// OWASP ZAP active scanning integration.
//
// Runs a full spider + active scan against the target and collects alerts.
// In passive-only mode (the `exposure` profile, isNonIntrusiveProfile) it
// spiders, waits for the passive scan queue to drain and reads the passive
// alerts; it never calls the active scanner, so it sends no attack payloads.
// Requires a running ZAP daemon (started by the "Start ZAP daemon" step in
// .github/workflows/scheduled-scans.yml — there is no docker-compose.yml).
// When ZAP_API_URL is not set, returns gracefully.

import type { Finding } from "../../lib/scanners/index";
import { currentLeftOutPattern } from "../../lib/leftOut";
import { outsideGuard } from "../../lib/publicNetwork";
import { refuseIfPaced } from "../../lib/testPace";
import { assertNotHalted, currentHalt } from "../../lib/toolHalt";
import { zapFindings } from "./zapFindings";

const ZAP_SPIDER_POLL_MS = 5_000;
const ZAP_SPIDER_TIMEOUT_MS = 120_000;
const ZAP_ASCAN_POLL_MS = 5_000;
const ZAP_ASCAN_TIMEOUT_MS = 300_000;
const ZAP_PSCAN_POLL_MS = 2_000;
const ZAP_PSCAN_TIMEOUT_MS = 120_000;

export type ZapAlert = {
  risk: string;
  name: string;
  description: string;
  url: string;
  /** The parameter ZAP attacked, when the alert has one. */
  param?: string;
  /** What ZAP sent; for the User Agent Fuzzer, the browser name it tried. */
  attack?: string;
  solution: string;
  reference: string;
};

export type ZapResult =
  | { status: "completed"; alerts: ZapAlert[]; findings: Finding[] }
  | { status: "not_configured"; alerts: []; note?: string }
  | { status: "error"; alerts: []; note: string };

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

async function pollUntilDone(
  base: string,
  statusPath: string,
  apiKey: string,
  intervalMs: number,
  timeoutMs: number
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    assertNotHalted();
    const resp = await zapGet<{ status: string }>(base, statusPath, apiKey);
    if (parseInt(resp.status, 10) >= 100) return;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error("ZAP scan timed out");
}

/**
 * Runs one ZAP scan to its end. ZAP scans from its own long-running service, so
 * if we stop waiting, for a halt or a timeout, it has to be told to stop or it
 * goes on sending requests to the customer's site.
 */
async function runZapScan(base: string, kind: "spider" | "ascan", targetUrl: string, apiKey: string, intervalMs: number, timeoutMs: number): Promise<void> {
  assertNotHalted();
  // The pages the customer never wants visited. Cleared first: ZAP keeps its list between scans.
  const leftOut = currentLeftOutPattern();
  if (leftOut) {
    await zapPost(base, `/JSON/${kind}/action/clearExcludedFromScan/`, {}, apiKey);
    await zapPost(base, `/JSON/${kind}/action/excludeFromScan/`, { regex: leftOut }, apiKey);
  }
  const { scan } = await zapPost<{ scan: string }>(base, `/JSON/${kind}/action/scan/`, { url: targetUrl }, apiKey);
  const stop = () => zapPost(base, `/JSON/${kind}/action/stop/`, { scanId: scan }, apiKey);
  const release = currentHalt()?.onHalt(stop);
  try {
    await pollUntilDone(base, `/JSON/${kind}/view/status/?scanId=${encodeURIComponent(scan)}`, apiKey, intervalMs, timeoutMs);
  } catch (err) {
    // On a halt the controller has already sent the stop.
    if (!currentHalt()?.halted) await stop().catch(() => undefined);
    throw err;
  } finally {
    release?.();
  }
}

// The passive scanner works through a queue of recorded messages; its alerts
// are only complete once that queue is empty.
async function pollPassiveQueue(base: string, apiKey: string): Promise<void> {
  const deadline = Date.now() + ZAP_PSCAN_TIMEOUT_MS;
  while (Date.now() < deadline) {
    const resp = await zapGet<{ recordsToScan: string }>(base, "/JSON/pscan/view/recordsToScan/", apiKey);
    if (parseInt(resp.recordsToScan, 10) === 0) return;
    await new Promise((r) => setTimeout(r, ZAP_PSCAN_POLL_MS));
  }
  throw new Error("ZAP passive scan timed out");
}

export type ZapOptions = {
  /** Spider and passive rules only: no active scan, no test payloads. */
  passiveOnly?: boolean;
};

export async function runZap(targetUrl: string, options: ZapOptions = {}): Promise<ZapResult> {
  const zapApiUrl = process.env.ZAP_API_URL;
  const zapApiKey = process.env.ZAP_API_KEY;

  if (!zapApiUrl) {
    return { status: "not_configured", alerts: [] };
  }

  if (!zapApiKey) {
    return { status: "not_configured", alerts: [], note: "ZAP_API_KEY is not set — skipping ZAP scan" };
  }

  try {
    // ZAP sends from its own service, where we can't hold it back.
    refuseIfPaced("zap");
    // --- Spider scan --------------------------------------------------------
    await runZapScan(zapApiUrl, "spider", targetUrl, zapApiKey, ZAP_SPIDER_POLL_MS, ZAP_SPIDER_TIMEOUT_MS);

    if (options.passiveOnly) {
      // --- Passive scan only ------------------------------------------------
      await pollPassiveQueue(zapApiUrl, zapApiKey);
    } else {
      // --- Active scan ------------------------------------------------------
      await runZapScan(zapApiUrl, "ascan", targetUrl, zapApiKey, ZAP_ASCAN_POLL_MS, ZAP_ASCAN_TIMEOUT_MS);
    }

    // --- Collect alerts -----------------------------------------------------
    const alertsResp = await zapGet<{ alerts: ZapAlert[] }>(
      zapApiUrl,
      `/JSON/core/view/alerts/?baseurl=${encodeURIComponent(targetUrl)}`,
      zapApiKey
    );

    const alerts: ZapAlert[] = alertsResp.alerts ?? [];

    return { status: "completed", alerts, findings: zapFindings(alerts) };
  } catch (err) {
    return {
      status: "error",
      alerts: [],
      note: `ZAP scan failed: ${(err as Error).message}`,
    };
  }
}
