// A name can pass the check and point somewhere private a moment later, when
// the request is sent. Each place that sends to an address somebody else chose
// is run here against real sockets, with the name answering a public address to
// the check and this machine's to the connection. Nothing may arrive.
import http from "node:http";
import dns from "node:dns";
import { readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("node:dns/promises", async (original) => {
  const real = await original<typeof import("node:dns/promises")>();
  const mod = { ...real, resolve4: vi.fn(async () => ["93.184.216.34"]), resolve6: vi.fn(async () => []) };
  return { ...mod, default: mod };
});

import { fetchFollowingSafely } from "./instantCheck";
import { validateNoSsrf } from "./ownership";
import { onlyPublic } from "./publicNetwork";
import { runZap } from "../worker/tools/zap";
import { runZapAjaxSpider } from "../worker/tools/zapAjaxSpider";
import { validateSiemWebhook } from "./siemIntegration";
import { deliverDueWebhooks } from "./webhookQueue";
import { dispatchScanCompletedWebhooks } from "./webhooks";
import { fakeSupabase } from "./phishing/testFixtures";

let server: http.Server;
let url: string;
let hits = 0;

beforeAll(async () => {
  server = http.createServer((_q, s) => {
    hits += 1;
    s.setHeader("connection", "close");
    s.end("inside");
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  url = `http://moved.example:${(server.address() as AddressInfo).port}/`;
});
afterAll(async () => {
  await new Promise((r) => server.close(r));
});
beforeEach(() => {
  hits = 0;
  vi.spyOn(dns, "lookup").mockImplementation(((_h: string, o: { all?: boolean }, cb: (...a: unknown[]) => void) => (o.all ? cb(null, [{ address: "127.0.0.1", family: 4 }]) : cb(null, "127.0.0.1", 4))) as never);
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("a name that moves to a private address after the check", () => {
  it("would be reached by a plain fetch (so the tests below prove something)", async () => {
    await validateNoSsrf(url);
    await fetch(url);
    expect(hits).toBe(1);
  });

  it("is not reached by the public site check", async () => {
    await expect(fetchFollowingSafely(url)).rejects.toThrow();
    expect(hits).toBe(0);
  });

  it("is not reached by a SIEM delivery", async () => {
    expect((await validateSiemWebhook(url, null, "json")).ok).toBe(false);
    expect(hits).toBe(0);
  });

  it("is not reached by a queued webhook", async () => {
    const { client: sb } = fakeSupabase((c) => (c.op === "select" ? { data: [{ id: "w", url, secret: "s", failure_count: 0, disabled_at: null }] } : {}));
    const row = { id: "d", webhook_id: "w", owner: "o", event_id: "e", event_type: "threat.new", payload: {}, attempt: 1 };
    const client = Object.assign(sb, { rpc: async () => ({ data: [row], error: null }) });
    const out = await deliverDueWebhooks(client as never);
    expect(out.claimed).toBe(1);
    expect(out.succeeded).toBe(0);
    expect(hits).toBe(0);
  });

  it("is not reached by a scan's webhook", async () => {
    const { client, calls } = fakeSupabase((c) => (c.op === "select" ? { data: [{ id: "w", url, secret: "s", failure_count: 0, disabled_at: null, events: ["scan.completed"] }] } : {}));
    await dispatchScanCompletedWebhooks(client, "o", { scan_id: "s" } as never);
    expect(calls.find((c) => c.op === "update")?.values).toMatchObject({ failure_count: 1 });
    expect(hits).toBe(0);
  }, 10_000);
});

describe("our own ZAP, beside the scan worker", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it.each([
    ["the scan", () => runZap("https://example.com")],
    ["the AJAX spider", () => runZapAjaxSpider("https://example.com")],
  ])("is still reached from inside a guarded job by %s", async (_name, run) => {
    vi.stubEnv("ZAP_API_URL", `http://127.0.0.1:${(server.address() as AddressInfo).port}`);
    vi.stubEnv("ZAP_API_KEY", "k");
    await onlyPublic<Promise<unknown>>(run);
    expect(hits).toBeGreaterThan(0);
  }, 20_000);
});

describe("every file that checks an address before a request", () => {
  it.each(["lib/ownership.ts", "lib/siemIntegration.ts", "lib/webhookSend.ts", "lib/instantCheck.ts"])("%s sends it with publicFetch", (file) => {
    const code = readFileSync(`src/${file}`, "utf8").replace(/^\s*(\/\/|\*).*$/gm, "");
    expect(code).toMatch(/publicFetch/);
    expect(code).not.toMatch(/(?<![\w.])fetch\(/);
  });

  it.each(["lib/webhookQueue.ts", "lib/webhooks.ts", "pages/api/webhooks/test.ts"])("%s sends through webhookSend.ts", (file) => {
    const code = readFileSync(`src/${file}`, "utf8").replace(/^\s*(\/\/|\*).*$/gm, "");
    expect(code).toMatch(/sendWebhook\(/);
    expect(code).not.toMatch(/(?<![\w.])fetch\(/);
  });

  it.each([
    ["scripts/run-queued-scan-jobs.ts", /onlyPublic\(\(\) => runOne\(/],
    ["scripts/run-easm-discovery.ts", /onlyPublic\(\(\) => runEasmPipeline\(/],
    ["lib/certificateReminders.ts", /onlyPublic\(\(\) => readCertificate\(/],
    ["lib/instantCheck.ts", /onlyPublic\(\(\) => Promise\.all\(\[checkTls/],
    ["lib/scanners/dns.ts", /publicFetch\(policyUrl/],
    ["lib/scanners/index.ts", /outsideGuard\(\(\) =>\s*fetch\(`\$\{zapApiUrl\}/],
  ])("%s runs guarded", (file, pattern) => {
    expect(readFileSync(`src/${file}`, "utf8")).toMatch(pattern);
  });
});
