// The queued webhook delivery (docs/THREAT-WATCH.md §7.3): signed with the
// documented hc-signature (verified here with verifySignatureHeader, the code
// docs/API.md shows), with hc-delivery-id and hc-event-id, retried with
// backoff, then dead; an event is never queued twice for one endpoint.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const { loadScanReport } = vi.hoisted(() => ({ loadScanReport: vi.fn() }));
vi.mock("./scanReportLoader", () => ({ loadScanReport }));

vi.mock("./ownership", () => ({
  validateNoSsrf: vi.fn(async (url: string) => {
    if (url.includes("169.254.")) throw new Error("private address");
  }),
}));

import { BACKOFF_MINUTES, MAX_ATTEMPTS, deliverDueWebhooks, deleteOldDeliveries, enqueueWebhookEvent, eventIdFor, nextAttemptAt, redeliverWebhook } from "./webhookQueue";
import { verifySignatureHeader } from "./webhooks";

const OWNER = "owner-1";
const T0 = new Date("2026-12-15T12:00:00.000Z");
const plus = (min: number) => new Date(T0.getTime() + min * 60_000);

function seed(hooks: Array<Record<string, unknown>> = [{ id: "wh1", owner: OWNER, url: "https://hooks.example.test/hc", secret: "whsec_test", failure_count: 0, disabled_at: null, events: ["threat.exposure.opened"] }]): MemoryDb {
  const db = memoryDb({ webhooks: hooks });
  db.setNow(T0.toISOString());
  return db;
}

const event = { id: eventIdFor("e1:opened:4"), type: "threat.exposure.opened", body: { id: eventIdFor("e1:opened:4"), event: "threat.exposure.opened", data: { exposure: { id: "e1" } } } };

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(T0);
});
afterEach(() => {
  vi.useRealTimers();
});

describe("enqueueWebhookEvent", () => {
  it("queues once per subscribed webhook, and a repeat is ignored", async () => {
    const db = seed([
      { id: "wh1", owner: OWNER, url: "https://a.example.test", secret: "s1", failure_count: 0, disabled_at: null, events: ["threat.exposure.opened"] },
      { id: "wh2", owner: OWNER, url: "https://b.example.test", secret: "s2", failure_count: 0, disabled_at: null, events: ["scan.completed"] },
      { id: "wh3", owner: OWNER, url: "https://c.example.test", secret: "s3", failure_count: 0, disabled_at: "2026-12-01T00:00:00Z", events: ["threat.exposure.opened"] },
      { id: "wh4", owner: "someone-else", url: "https://d.example.test", secret: "s4", failure_count: 0, disabled_at: null, events: ["threat.exposure.opened"] },
    ]);
    expect(await enqueueWebhookEvent(db.client, OWNER, event)).toEqual({ queued: 1, error: null });
    await enqueueWebhookEvent(db.client, OWNER, event);
    expect(db.rows("webhook_deliveries")).toEqual([expect.objectContaining({ webhook_id: "wh1", event_id: event.id, owner: OWNER, status: "pending" })]);
  });

  it("makes stable event ids", () => {
    expect(eventIdFor("x")).toBe(eventIdFor("x"));
    expect(eventIdFor("x")).toMatch(/^evt_[a-f0-9]{32}$/);
    expect(eventIdFor("x")).not.toBe(eventIdFor("y"));
  });
});

describe("deliverDueWebhooks", () => {
  it("signs with the documented scheme and sends hc-delivery-id and hc-event-id", async () => {
    const db = seed();
    await enqueueWebhookEvent(db.client, OWNER, event);
    const fetchImpl = vi.fn(async () => new Response("ok", { status: 200 }));
    const r = await deliverDueWebhooks(db.client, { fetchImpl, now: () => T0 });
    expect(r).toMatchObject({ claimed: 1, succeeded: 1, dead: 0 });

    const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("https://hooks.example.test/hc");
    const headers = init.headers as Record<string, string>;
    const row = db.rows("webhook_deliveries")[0];
    expect(headers["hc-delivery-id"]).toBe(row.id);
    expect(headers["hc-event-id"]).toBe(event.id);
    expect(headers["hc-event"]).toBe("threat.exposure.opened");
    expect(verifySignatureHeader("whsec_test", init.body as string, headers["hc-signature"])).toBe(true);
    expect(verifySignatureHeader("whsec_wrong", init.body as string, headers["hc-signature"])).toBe(false);
    expect(JSON.parse(init.body as string)).toMatchObject({ id: event.id, event: "threat.exposure.opened", sent_at: T0.toISOString() });
    expect(row).toMatchObject({ status: "succeeded", attempt: 1, response_code: 200, delivered_at: T0.toISOString() });
    expect(db.rows("webhooks")[0].last_success_at).toBe(T0.toISOString());

    // Delivered: the next run sends nothing.
    db.setNow(plus(60).toISOString());
    expect((await deliverDueWebhooks(db.client, { fetchImpl, now: () => plus(60) })).claimed).toBe(0);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
  });

  it("retries at 1, 5, 30, 120 and 720 minutes, then marks it dead, never sending it twice at once", async () => {
    const db = seed();
    await enqueueWebhookEvent(db.client, OWNER, event);
    const fetchImpl = vi.fn(async () => new Response("no", { status: 500 }));
    let now = T0;
    for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt++) {
      db.setNow(now.toISOString());
      const r = await deliverDueWebhooks(db.client, { fetchImpl, now: () => now });
      expect(r.claimed).toBe(1);
      // Not due yet: a run straight after claims nothing.
      expect((await deliverDueWebhooks(db.client, { fetchImpl, now: () => now })).claimed).toBe(0);
      const row = db.rows("webhook_deliveries")[0];
      expect(row.attempt).toBe(attempt);
      expect(row.response_code).toBe(500);
      if (attempt < MAX_ATTEMPTS) {
        expect(row.status).toBe("pending");
        expect(row.next_attempt_at).toBe(new Date(now.getTime() + BACKOFF_MINUTES[attempt - 1] * 60_000).toISOString());
        now = new Date(row.next_attempt_at as string);
      } else {
        expect(row.status).toBe("dead");
        expect(r.deadIds).toEqual([{ id: row.id, owner: OWNER }]);
      }
    }
    expect(fetchImpl).toHaveBeenCalledTimes(MAX_ATTEMPTS);
    expect(db.rows("webhooks")[0].failure_count).toBe(MAX_ATTEMPTS);
  });

  it("refuses an address that resolves privately, without sending", async () => {
    const db = seed([{ id: "wh1", owner: OWNER, url: "https://169.254.169.254/x", secret: "s", failure_count: 0, disabled_at: null, events: ["threat.exposure.opened"] }]);
    await enqueueWebhookEvent(db.client, OWNER, event);
    const fetchImpl = vi.fn();
    await deliverDueWebhooks(db.client, { fetchImpl, now: () => T0 });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(db.rows("webhook_deliveries")[0]).toMatchObject({ status: "pending", attempt: 1, error: expect.stringContaining("Refused") });
  });

  it("auto-disables a webhook after 20 consecutive failures and stops retrying its deliveries", async () => {
    const db = seed([{ id: "wh1", owner: OWNER, url: "https://hooks.example.test/hc", secret: "s", failure_count: 19, disabled_at: null, events: ["threat.exposure.opened"] }]);
    await enqueueWebhookEvent(db.client, OWNER, event);
    const fetchImpl = vi.fn(async () => {
      throw new Error("ECONNREFUSED");
    });
    await deliverDueWebhooks(db.client, { fetchImpl, now: () => T0 });
    expect(db.rows("webhooks")[0].disabled_at).toBe(T0.toISOString());
    expect(db.rows("webhook_deliveries")[0]).toMatchObject({ status: "pending", error: "Could not connect" });
    db.setNow(plus(2).toISOString());
    await deliverDueWebhooks(db.client, { fetchImpl, now: () => plus(2) });
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(db.rows("webhook_deliveries")[0].status).toBe("dead");
  });
});

describe("redeliverWebhook", () => {
  it("puts the owner's delivery back in the queue with the same ids", async () => {
    const db = seed();
    await enqueueWebhookEvent(db.client, OWNER, event);
    Object.assign(db.rows("webhook_deliveries")[0], { status: "dead", attempt: 6 });
    const id = db.rows("webhook_deliveries")[0].id as string;
    expect(await redeliverWebhook(db.client, "someone-else", id, T0)).toMatchObject({ ok: false, status: 404 });
    expect(await redeliverWebhook(db.client, OWNER, id, T0)).toEqual({ ok: true });
    expect(db.rows("webhook_deliveries")[0]).toMatchObject({ id, event_id: event.id, status: "pending", attempt: 0, redelivered_at: T0.toISOString() });
    const fetchImpl = vi.fn(async () => new Response("ok", { status: 200 }));
    await deliverDueWebhooks(db.client, { fetchImpl, now: () => T0 });
    expect((fetchImpl.mock.calls[0] as unknown as [string, RequestInit])[1].headers).toMatchObject({ "hc-delivery-id": id, "hc-event-id": event.id });
  });
});

describe("helpers", () => {
  it("has no next attempt after the last backoff step", () => {
    expect(nextAttemptAt(1, T0)).toBe(plus(1).toISOString());
    expect(nextAttemptAt(MAX_ATTEMPTS, T0)).toBeNull();
  });

  it("deletes deliveries older than 30 days", async () => {
    const db = memoryDb({ webhook_deliveries: [{ id: "old", status: "dead", created_at: "2026-11-01T00:00:00.000Z" }, { id: "new", status: "succeeded", created_at: "2026-12-14T00:00:00.000Z" }] });
    expect(await deleteOldDeliveries(db.client, T0)).toEqual({ deleted: 1, error: null });
    expect(db.rows("webhook_deliveries").map((r) => r.id)).toEqual(["new"]);
  });
});

describe("a kept scan.completed", () => {
  const hook = { id: "wh1", owner: OWNER, url: "https://hooks.example.test/hc", secret: "whsec_test", failure_count: 1, disabled_at: null, events: ["scan.completed"] };
  const kept = { id: "d1", owner: OWNER, webhook_id: "wh1", event_id: "evt_abcdef0123456789", event_type: "scan.completed", payload: { event: "scan.completed", data: { scan_id: "scan-1" } }, status: "pending", attempt: 1, next_attempt_at: T0.toISOString() };
  const ok = () => vi.fn(async () => new Response("ok", { status: 200 }));
  function db() {
    const d = memoryDb({ webhooks: [{ ...hook }], webhook_deliveries: [{ ...kept }] });
    d.setNow(T0.toISOString());
    return d;
  }
  beforeEach(() => {
    loadScanReport.mockReset();
  });

  it("is sent with the whole report, the same shape as the first time", async () => {
    const report = { scan_id: "scan-1", score: 80, findings: [{ check_id: "a" }] };
    loadScanReport.mockResolvedValue({ ok: true, report });
    const d = db();
    const fetchImpl = ok();
    expect(await deliverDueWebhooks(d.client, { fetchImpl, now: () => T0 })).toMatchObject({ succeeded: 1, errors: [] });
    expect(loadScanReport).toHaveBeenCalledWith(d.client, OWNER, "scan-1");
    const [, init] = fetchImpl.mock.calls[0] as unknown as [string, { body: string; headers: Record<string, string> }];
    expect(JSON.parse(init.body)).toEqual({ event: "scan.completed", sent_at: T0.toISOString(), data: report });
    expect(init.headers).toMatchObject({ "hc-delivery-id": "d1", "hc-event-id": "evt_abcdef0123456789", "hc-event": "scan.completed" });
    expect(verifySignatureHeader("whsec_test", init.body, init.headers["hc-signature"])).toBe(true);
  });

  it("ends when the scan has been deleted, without blaming the endpoint", async () => {
    loadScanReport.mockResolvedValue({ ok: false, status: 404, error: "Scan not found" });
    const d = db();
    const fetchImpl = ok();
    expect(await deliverDueWebhooks(d.client, { fetchImpl, now: () => T0 })).toMatchObject({ dead: 1, errors: [] });
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(d.rows("webhook_deliveries")[0]).toMatchObject({ status: "dead", error: "This scan is no longer here." });
    expect(d.rows("webhooks")[0].failure_count).toBe(1);
  });

  it.each([
    ["can't be read", () => loadScanReport.mockResolvedValue({ ok: false, status: 500, error: undefined, cause: { message: "down" } })],
    ["read throws", () => loadScanReport.mockRejectedValue(new Error("down"))],
  ])("waits and says so when the report %s, without blaming the endpoint", async (_name, arrange) => {
    arrange();
    const d = db();
    const fetchImpl = ok();
    const r = await deliverDueWebhooks(d.client, { fetchImpl, now: () => T0 });
    expect(r).toMatchObject({ retrying: 1, dead: 0 });
    expect(r.errors).toHaveLength(1);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(d.rows("webhook_deliveries")[0]).toMatchObject({ status: "pending", attempt: 2 });
    expect(d.rows("webhooks")[0].failure_count).toBe(1);
  });
});
