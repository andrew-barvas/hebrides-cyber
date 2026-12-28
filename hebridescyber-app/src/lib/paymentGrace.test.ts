import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { send } = vi.hoisted(() => ({ send: vi.fn() }));
vi.mock("./email", async (original) => ({ ...(await original<typeof import("./email")>()), sendEmail: send }));

import { graceDate, lapseExpiredGrace, sendPaymentFailedEmail, startGrace } from "./paymentGrace";
import { subscriptionGrants } from "./planAccess";
import { memoryDb } from "./threatWatch/testDb";

const NOW = new Date("2026-12-25T10:00:00Z");
const after = (days: number) => new Date(NOW.getTime() + days * 86_400_000);
const seed = (over: Record<string, unknown> = {}) =>
  memoryDb({
    subscriptions: [
      { id: "s1", owner: "ann", plan: "pro", status: "active", stripe_subscription_id: "sub_1", grace_until: null, ...over },
      { id: "s2", owner: "bob", plan: "basic", status: "active", stripe_subscription_id: "sub_2", grace_until: null },
    ],
    users: [{ id: "ann", email: "ann@example.test" }, { id: "bob", email: "bob@example.test" }],
  });
type Db = ReturnType<typeof seed>;
const ann = (db: Db) => db.rows("subscriptions").find((r) => r.owner === "ann")!;

beforeEach(() => {
  send.mockReset().mockResolvedValue({ ok: true });
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("startGrace", () => {
  it("gives 7 days and keeps the plan on", async () => {
    const db = seed();
    expect(await startGrace(db.client, "sub_1", NOW)).toEqual({ owner: "ann", plan: "pro", until: "2027-01-01T10:00:00.000Z" });
    expect(ann(db)).toMatchObject({ status: "active", grace_until: "2027-01-01T10:00:00.000Z" });
    expect(subscriptionGrants(ann(db), "pro")).toBe(true);
    expect(db.rows("subscriptions").find((r) => r.owner === "bob")!.grace_until).toBeNull();
  });

  it("isn't extended by a retry, before or after it has lapsed", async () => {
    const db = seed();
    await startGrace(db.client, "sub_1", NOW);
    expect(await startGrace(db.client, "sub_1", after(3))).toBeNull();
    expect(ann(db).grace_until).toBe("2027-01-01T10:00:00.000Z");
    await lapseExpiredGrace(db.client, after(8));
    expect(await startGrace(db.client, "sub_1", after(9))).toBeNull();
    expect(ann(db).status).toBe("past_due");
  });

  it("doesn't bring back a plan that is already off", async () => {
    for (const status of ["cancelled", "inactive", "past_due"]) {
      const db = seed({ status });
      expect(await startGrace(db.client, "sub_1", NOW), status).toBeNull();
      expect(ann(db).status).toBe(status);
    }
  });
});

describe("lapseExpiredGrace", () => {
  it("says so when a customer's email was refused, because the next run won't find them again", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    send.mockResolvedValue({ ok: false, error: "refused" });
    await expect(lapseExpiredGrace(seed({ grace_until: NOW.toISOString() }).client, NOW)).rejects.toThrow(/email to ann was refused/);
  });

  it("leaves the plan on until the time is up, then turns it off with one email", async () => {
    const db = seed();
    await startGrace(db.client, "sub_1", NOW);
    expect(await lapseExpiredGrace(db.client, after(6.9))).toBe(0);
    expect(ann(db).status).toBe("active");
    expect(send).not.toHaveBeenCalled();

    expect(await lapseExpiredGrace(db.client, after(7))).toBe(1);
    expect(ann(db).status).toBe("past_due");
    expect(subscriptionGrants(ann(db), "basic")).toBe(false);
    expect(send).toHaveBeenCalledTimes(1);
    expect(send.mock.calls[0][0]).toMatchObject({ to: "ann@example.test", subject: "Your Hebrides Cyber scans have paused" });

    expect(await lapseExpiredGrace(db.client, after(8))).toBe(0);
    expect(send).toHaveBeenCalledTimes(1);
    expect(db.rows("subscriptions").find((r) => r.owner === "bob")!.status).toBe("active");
  });

  it("says who wasn't told when an address can't be read, and still tells everyone else", async () => {
    const db = seed();
    await startGrace(db.client, "sub_1", NOW);
    await startGrace(db.client, "sub_2", NOW);
    let reads = 0;
    const client = {
      from(table: string) {
        if (table !== "users" || ++reads > 1) return db.client.from(table);
        return { select: () => ({ eq: () => ({ maybeSingle: async () => ({ data: null, error: { message: "connection lost" } }) }) }) };
      },
    } as unknown as Db["client"];

    await expect(lapseExpiredGrace(client, after(8))).rejects.toThrow("no email to ann: connection lost");
    expect(db.rows("subscriptions").map((r) => r.status)).toEqual(["past_due", "past_due"]);
    expect(send.mock.calls.map(([mail]) => mail.to)).toEqual(["bob@example.test"]);
  });
});

describe("the emails", () => {
  it("give the date in the UK, wherever the server is", () => {
    // Half past midnight on the 2nd in summer time; the servers run in UTC.
    expect(graceDate("2026-07-01T23:30:00Z")).toBe("2 July 2026");
  });

  it("says how long the plan stays on, and where to fix it", async () => {
    await sendPaymentFailedEmail("ann@example.test", "pro", "2027-01-01T10:00:00.000Z");
    const { html } = send.mock.calls[0][0];
    expect(html).toContain("the Pro plan");
    expect(html).toContain("carry on until 1 January 2027");
    expect(html).toMatch(/<a href="[^"]+\/account">/);
  });
});
