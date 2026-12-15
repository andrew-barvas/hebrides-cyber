// runWebhookDeliveries: the flag, the kill switch, batching, and the dead audit.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { memoryDb, type MemoryDb } from "./testDb";

vi.mock("../ownership", () => ({ validateNoSsrf: vi.fn(async () => {}) }));

import { MAX_ATTEMPTS, enqueueWebhookEvent, eventIdFor } from "../webhookQueue";
import { runWebhookDeliveries } from "./deliveries";

const OWNER = "owner-1";
const T0 = new Date("2026-12-15T12:00:00.000Z");

function seed(switches: Array<{ tool_name: string; disabled: boolean }> = []): MemoryDb {
  const db = memoryDb({
    webhooks: [{ id: "wh1", owner: OWNER, url: "https://hooks.example.test/hc", secret: "whsec_test", failure_count: 0, disabled_at: null, events: ["threat.exposure.opened"] }],
    tool_kill_switches: switches,
  });
  db.setNow(T0.toISOString());
  return db;
}

async function queue(db: MemoryDb, n: number) {
  for (let i = 0; i < n; i++) {
    const id = eventIdFor(`e${i}:opened`);
    await enqueueWebhookEvent(db.client, OWNER, { id, type: "threat.exposure.opened", body: { id, event: "threat.exposure.opened", data: {} } });
  }
}

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(T0);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllEnvs();
});

describe("runWebhookDeliveries", () => {
  it("drains the queue in batches", async () => {
    const db = seed();
    await queue(db, 5);
    const fetchImpl = vi.fn(async () => new Response("ok", { status: 200 }));
    const r = await runWebhookDeliveries(db.client, { fetchImpl, limit: 2, now: () => T0 });
    expect(r).toMatchObject({ skipped: null, batches: 3, claimed: 5, succeeded: 5, dead: 0, errors: [] });
    expect(fetchImpl).toHaveBeenCalledTimes(5);
  });

  it("stops after maxBatches", async () => {
    const db = seed();
    await queue(db, 5);
    const fetchImpl = vi.fn(async () => new Response("ok", { status: 200 }));
    const r = await runWebhookDeliveries(db.client, { fetchImpl, limit: 2, maxBatches: 1, now: () => T0 });
    expect(r).toMatchObject({ batches: 1, claimed: 2 });
  });

  it("audits a delivery that runs out of retries", async () => {
    const db = seed();
    await queue(db, 1);
    db.rows("webhook_deliveries")[0].attempt = MAX_ATTEMPTS - 1;
    const audit = vi.fn(async () => {});
    const r = await runWebhookDeliveries(db.client, { fetchImpl: async () => new Response("no", { status: 500 }), audit, now: () => T0 });
    expect(r.dead).toBe(1);
    expect(audit).toHaveBeenCalledWith(db.client, expect.objectContaining({ action: "webhook_delivery.dead", ownerId: OWNER }));
  });

  it("does nothing while Threat Watch is off, the switch is off, or the switches can't be read", async () => {
    const fetchImpl = vi.fn();
    vi.stubEnv("THREAT_WATCH_ENABLED", "false");
    expect((await runWebhookDeliveries(seed().client, { fetchImpl })).skipped).toMatch(/THREAT_WATCH_ENABLED/);
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");

    const paused = seed([{ tool_name: "threat_watch.webhooks", disabled: true }]);
    await queue(paused, 1);
    expect((await runWebhookDeliveries(paused.client, { fetchImpl })).skipped).toMatch(/switch is off/);

    const broken = seed();
    broken.fail({ table: "tool_kill_switches", op: "select", message: "down" });
    const r = await runWebhookDeliveries(broken.client, { fetchImpl });
    expect(r.errors).toHaveLength(1);
    expect(fetchImpl).not.toHaveBeenCalled();
  });
});
