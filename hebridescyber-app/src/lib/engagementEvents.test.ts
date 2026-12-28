import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { queueFindingConfirmed, queueReportPublished, queueRetestRecorded } from "./engagementEvents";
import { memoryDb } from "./threatWatch/testDb";
import { ENGAGEMENT_EVENT_TYPES } from "./threatWatch/alertRouting";

const world = (events: string[]) => memoryDb({ webhooks: [{ id: "w1", owner: "ann", events, disabled_at: null }, { id: "w2", owner: "bob", events, disabled_at: null }], webhook_deliveries: [] });
type Sent = { event_id: string; event_type: string; webhook_id: string; payload: { id: string; event: string; data: Record<string, unknown> } };
const sent = (d: ReturnType<typeof world>) => d.rows("webhook_deliveries") as unknown as Sent[];
/** With more on it than an event may say. */
const engagement = { id: "e1", owner: "ann", reference: "HC-1", customer_name: "HIDDEN name", roe_signed_by_name: "HIDDEN signer" };
const links = { engagement: "https://www.hebridescyber.co.uk/dashboard/engagements/e1" };

let errors: ReturnType<typeof vi.spyOn>;
beforeEach(() => {
  vi.useFakeTimers();
  errors = vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("engagement events", () => {
  it("say what happened, the reference, the severity and where to sign in, and nothing else", async () => {
    const d = world([...ENGAGEMENT_EVENT_TYPES]);
    await queueFindingConfirmed(d.client, engagement, "f1", "high");
    await queueReportPublished(d.client, engagement, "r1", "2026-12-10T00:00:00Z");
    await queueRetestRecorded(d.client, engagement, "t1");
    expect(sent(d).map((s) => [s.webhook_id, s.event_type, s.payload.event])).toEqual(ENGAGEMENT_EVENT_TYPES.map((t) => ["w1", t, t]));
    expect(sent(d).map((s) => s.payload.data)).toEqual([
      { engagement_id: "e1", reference: "HC-1", severity: "high", links },
      { engagement_id: "e1", reference: "HC-1", links },
      { engagement_id: "e1", reference: "HC-1", links },
    ]);
    for (const s of sent(d)) expect(Object.keys(s.payload).sort()).toEqual(["created_at", "data", "event", "id"]);
    expect(JSON.stringify(sent(d))).not.toContain("HIDDEN");
  });

  it("are queued once per finding, publication and retest", async () => {
    const d = world([...ENGAGEMENT_EVENT_TYPES]);
    for (let i = 0; i < 2; i++) {
      await queueFindingConfirmed(d.client, engagement, "f1", i === 0 ? "high" : "critical");
      await queueReportPublished(d.client, engagement, "r1", "2026-12-10T00:00:00Z");
      await queueRetestRecorded(d.client, engagement, "t1");
    }
    expect(sent(d)).toHaveLength(3);
    await queueFindingConfirmed(d.client, engagement, "f2", "low");
    await queueReportPublished(d.client, engagement, "r1", "2026-12-12T00:00:00Z"); // published again, corrected
    await queueRetestRecorded(d.client, engagement, "t2");
    expect(new Set(sent(d).map((s) => s.event_id)).size).toBe(6);
  });

  it("go only to a webhook that asked for that one", async () => {
    const d = world(["scan.completed", "scan.failed", "findings.new", "engagement.report_published"]);
    await queueFindingConfirmed(d.client, engagement, "f1", "high");
    await queueRetestRecorded(d.client, engagement, "t1");
    expect(sent(d)).toEqual([]);
    await queueReportPublished(d.client, engagement, "r1", "2026-12-10T00:00:00Z");
    expect(sent(d)).toHaveLength(1);
  });

  it("never throw, are tried again, and log neither the reference nor the database's words", async () => {
    const d = world([...ENGAGEMENT_EVENT_TYPES]);
    d.fail({ table: "webhooks", op: "select", message: "blip", once: true });
    const first = queueFindingConfirmed(d.client, engagement, "f1", "high");
    await vi.runAllTimersAsync();
    await first;
    expect(sent(d)).toHaveLength(1);

    d.fail({ table: "webhooks", op: "select", message: "secret column" });
    const second = queueReportPublished(d.client, engagement, "r1", "2026-12-10T00:00:00Z");
    await vi.runAllTimersAsync();
    await expect(second).resolves.toBeUndefined();
    expect(sent(d)).toHaveLength(1);
    expect(errors).toHaveBeenCalledOnce();
    expect(JSON.stringify(errors.mock.calls)).toMatch(/engagement\.report_published/);
    expect(JSON.stringify(errors.mock.calls)).not.toMatch(/HC-1|secret column/);
  });
});
