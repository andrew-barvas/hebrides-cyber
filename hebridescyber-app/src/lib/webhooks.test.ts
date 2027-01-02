import { describe, it, expect, vi, afterEach } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { ScanReport } from "./scanReport";

// validateNoSsrf (src/lib/ownership.ts) resolves the target hostname via
// real DNS — mocked here the same way src/lib/scanners/dns.test.ts mocks
// node:dns/promises, so these tests are deterministic and don't depend on
// a live network call. The private-IP/metadata-IP cases below use bare IP
// literals instead, which validateNoSsrf checks without any DNS lookup at
// all, so they don't need this mock to be meaningful.
const { resolve4Mock, resolve6Mock } = vi.hoisted(() => ({
  resolve4Mock: vi.fn(),
  resolve6Mock: vi.fn(),
}));
// Static factory (not `importOriginal`), and with a `default` export
// mirroring the named ones — see src/lib/scanners/dns.test.ts's identical
// mock for why both of those specifics matter (an importOriginal-based
// mock silently never intercepts the instance ownership.ts imports).
vi.mock("node:dns/promises", () => {
  const exports = { resolve4: resolve4Mock, resolve6: resolve6Mock };
  return { ...exports, default: exports };
});

import { dispatchScanCompletedWebhooks, verifySignatureHeader } from "./webhooks";
import { memoryDb } from "./threatWatch/testDb";

function report(): ScanReport {
  return {
    scan_id: "scan-1",
    target_url: "https://example.com",
    status: "completed",
    created_at: "2026-03-01T00:00:00Z",
    score: 80,
    findings: [],
    fixed_findings: [],
    critical_paths: [],
  } as unknown as ScanReport;
}

function makeSupabase(webhookRows: unknown[]) {
  const updateCalls: Array<Record<string, unknown>> = [];
  const supabase = {
    from: () => ({
      select: () => ({
        eq: () => ({
          is: () => Promise.resolve({ data: webhookRows, error: null }),
        }),
      }),
      update: (patch: Record<string, unknown>) => {
        updateCalls.push(patch);
        return { eq: () => Promise.resolve({ data: null, error: null }) };
      },
    }),
  };
  return { supabase: supabase as unknown as SupabaseClient, updateCalls };
}

describe("dispatchScanCompletedWebhooks", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("delivers to a webhook whose URL resolves to a public address", async () => {
    resolve4Mock.mockResolvedValue(["93.184.216.34"]);
    resolve6Mock.mockRejectedValue(new Error("ENODATA"));
    const fetchMock = vi.fn().mockResolvedValue({ ok: true });
    global.fetch = fetchMock;

    const { supabase, updateCalls } = makeSupabase([
      { id: "wh-1", url: "https://example.com/hook", secret: "whsec_x", failure_count: 0 },
    ]);

    await dispatchScanCompletedWebhooks(supabase, "owner-1", report());

    expect(fetchMock).toHaveBeenCalledWith("https://example.com/hook", expect.any(Object));
    expect(updateCalls[0]).toMatchObject({ failure_count: 0 });
  });

  it("sends hc-delivery-id per endpoint and one hc-event-id per scan, signed as documented", async () => {
    resolve4Mock.mockResolvedValue(["93.184.216.34"]);
    resolve6Mock.mockRejectedValue(new Error("ENODATA"));
    const fetchMock = vi.fn().mockResolvedValue({ ok: true });
    global.fetch = fetchMock;
    const { supabase } = makeSupabase([
      { id: "wh-1", url: "https://example.com/a", secret: "whsec_x", failure_count: 0 },
      { id: "wh-2", url: "https://example.com/b", secret: "whsec_y", failure_count: 0, events: ["scan.completed", "threat.exposure.opened"] },
    ]);

    await dispatchScanCompletedWebhooks(supabase, "owner-1", report());

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const sent = fetchMock.mock.calls.map(([, init]) => init as { headers: Record<string, string>; body: string });
    for (const s of sent) {
      expect(s.headers["hc-delivery-id"]).toMatch(/^[0-9a-f-]{36}$/);
      expect(s.headers["hc-event-id"]).toMatch(/^evt_[0-9a-f]{32}$/);
      expect(s.headers["hc-event"]).toBe("scan.completed");
    }
    expect(sent[0].headers["hc-delivery-id"]).not.toBe(sent[1].headers["hc-delivery-id"]);
    expect(sent[0].headers["hc-event-id"]).toBe(sent[1].headers["hc-event-id"]);
    expect(verifySignatureHeader("whsec_x", sent[0].body, sent[0].headers["hc-signature"])).toBe(true);
  });

  it("sends a Teams channel a card, not the raw report it can't read", async () => {
    resolve4Mock.mockResolvedValue(["93.184.216.34"]);
    resolve6Mock.mockRejectedValue(new Error("ENODATA"));
    const fetchMock = vi.fn().mockResolvedValue({ ok: true });
    global.fetch = fetchMock;
    const url = "https://env1.aa.environment.api.powerplatform.com:443/powerautomate/automations/direct/cu/25/workflows/abc/triggers/manual/paths/invoke?api-version=1&sig=x";
    const { supabase } = makeSupabase([{ id: "wh-1", url, secret: "whsec_x", failure_count: 0 }]);

    await dispatchScanCompletedWebhooks(supabase, "owner-1", report());

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const sent = JSON.parse(fetchMock.mock.calls[0][1].body);
    expect(sent.type).toBe("message");
    expect(sent.attachments[0].contentType).toBe("application/vnd.microsoft.card.adaptive");
  });

  it("skips a webhook subscribed only to Threat Watch events", async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true });
    global.fetch = fetchMock;
    const { supabase, updateCalls } = makeSupabase([
      { id: "wh-1", url: "https://example.com/a", secret: "whsec_x", failure_count: 0, events: ["threat.exposure.opened"] },
    ]);

    await dispatchScanCompletedWebhooks(supabase, "owner-1", report());

    expect(fetchMock).not.toHaveBeenCalled();
    expect(updateCalls).toEqual([]);
  });

  // Regression guard: this is the real SSRF fix for the generic
  // customer-webhook path — unlike the Slack/Teams vendor integrations
  // (webhookUrlValidation.ts's fixed allowlist), a webhook URL here is
  // genuinely arbitrary owner-controlled infrastructure, so the check has
  // to be validateNoSsrf's private-IP/metadata-endpoint block, re-run on
  // every delivery (not just at registration) since DNS can legitimately
  // repoint between save time and a scan firing weeks later.
  it("never calls fetch for a webhook URL that resolves to a private/metadata IP", async () => {
    const fetchMock = vi.fn();
    global.fetch = fetchMock;

    const { supabase, updateCalls } = makeSupabase([
      { id: "wh-1", url: "https://169.254.169.254/latest/meta-data/", secret: "whsec_x", failure_count: 0 },
    ]);

    await dispatchScanCompletedWebhooks(supabase, "owner-1", report());

    expect(fetchMock).not.toHaveBeenCalled();
    // Still recorded as a failed delivery, same accounting as a real network failure.
    expect(updateCalls[0]).toMatchObject({ failure_count: 1 });
  });

  it("never throws out of dispatch even when every delivery is SSRF-blocked", async () => {
    global.fetch = vi.fn();
    const { supabase } = makeSupabase([{ id: "wh-1", url: "http://127.0.0.1/hook", secret: "whsec_x", failure_count: 0 }]);

    await expect(dispatchScanCompletedWebhooks(supabase, "owner-1", report())).resolves.toBeUndefined();
  });
});

describe("a scan.completed the endpoint didn't accept", () => {
  const hook = { id: "wh-1", owner: "owner-1", url: "https://example.com/hook", secret: "whsec_x", failure_count: 0, disabled_at: null, events: ["scan.completed"] };

  async function dispatch(db: ReturnType<typeof memoryDb>, answer: () => Promise<unknown>) {
    resolve4Mock.mockResolvedValue(["93.184.216.34"]);
    resolve6Mock.mockRejectedValue(new Error("ENODATA"));
    const fetchMock = vi.fn(answer);
    global.fetch = fetchMock as unknown as typeof fetch;
    vi.useFakeTimers({ toFake: ["setTimeout"] });
    try {
      const done = dispatchScanCompletedWebhooks(db.client, "owner-1", report());
      await vi.runAllTimersAsync();
      await done;
    } finally {
      vi.useRealTimers();
    }
    return fetchMock;
  }

  it("is kept in the queue after the quick retry, with the ids it was sent with", async () => {
    const db = memoryDb({ webhooks: [hook] });
    const before = Date.now();
    const fetchMock = await dispatch(db, async () => ({ ok: false, status: 503 }));

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const headers = (fetchMock.mock.calls[0] as unknown as [string, { headers: Record<string, string> }])[1].headers;
    const rows = db.rows("webhook_deliveries");
    expect(rows).toEqual([
      expect.objectContaining({
        id: headers["hc-delivery-id"],
        event_id: headers["hc-event-id"],
        owner: "owner-1",
        webhook_id: "wh-1",
        event_type: "scan.completed",
        status: "pending",
        attempt: 1,
        response_code: 503,
        error: "HTTP 503",
      }),
    ]);
    expect(Date.parse(rows[0].next_attempt_at as string)).toBeGreaterThanOrEqual(before + 60_000);
  });

  it("keeps which scan it was, not the report, which can be too big for a queued row", async () => {
    const db = memoryDb({ webhooks: [hook] });
    await dispatch(db, async () => ({ ok: false, status: 500 }));
    expect(db.rows("webhook_deliveries")[0].payload).toEqual({ event: "scan.completed", data: { scan_id: "scan-1" } });
  });

  it("is not kept when the retry gets through", async () => {
    const db = memoryDb({ webhooks: [hook] });
    let n = 0;
    await dispatch(db, async () => (n++ === 0 ? { ok: false, status: 502 } : { ok: true, status: 200 }));
    expect(db.rows("webhook_deliveries")).toEqual([]);
  });

  it("still counts the failure when it can't be kept, and never throws", async () => {
    const logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const db = memoryDb({ webhooks: [hook] });
    db.fail({ table: "webhook_deliveries", op: "upsert", message: "down" });
    await dispatch(db, async () => ({ ok: false, status: 500 }));
    expect(db.rows("webhooks")[0].failure_count).toBe(1);
    expect(logged).toHaveBeenCalledWith(expect.stringContaining("could not keep"));
  });
});
