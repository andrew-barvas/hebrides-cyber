import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { send } = vi.hoisted(() => ({ send: vi.fn() }));
vi.mock("./email", async (original) => ({ ...(await original<typeof import("./email")>()), sendEmail: send }));

import { endFinishedPlans } from "./planEnd";
import { isPlanEndDate, planEndDate, ukToday } from "./planEndDate";
import { subscriptionGrants } from "./planAccess";
import { memoryDb } from "./threatWatch/testDb";

const seed = (over: Record<string, unknown> = {}) =>
  memoryDb({
    subscriptions: [
      { id: "s1", owner: "ann", plan: "pro", status: "active", source: "admin", plan_ends_on: "2027-02-20", ...over },
      { id: "s2", owner: "bob", plan: "basic", status: "active", source: "admin", plan_ends_on: null },
    ],
    users: [{ id: "ann", email: "ann@example.test" }, { id: "bob", email: "bob@example.test" }],
  });
const row = (db: ReturnType<typeof seed>, owner: string) => db.rows("subscriptions").find((r) => r.owner === owner)!;

beforeEach(() => {
  send.mockReset().mockResolvedValue({ ok: true });
});
afterEach(() => {
  vi.restoreAllMocks();
});

describe("endFinishedPlans", () => {
  it("keeps the plan through its last day, then ends it with one email", async () => {
    const db = seed();
    expect(await endFinishedPlans(db.client, new Date("2027-02-20T23:59:00Z"))).toBe(0);
    expect(row(db, "ann").status).toBe("active");

    expect(await endFinishedPlans(db.client, new Date("2027-02-21T00:10:00Z"))).toBe(1);
    expect(row(db, "ann").status).toBe("cancelled");
    expect(subscriptionGrants(row(db, "ann"), "basic")).toBe(false);
    expect(send).toHaveBeenCalledTimes(1);
    expect(send.mock.calls[0][0]).toMatchObject({ to: "ann@example.test", subject: "Your free Hebrides Cyber plan has ended" });
    expect(send.mock.calls[0][0].html).toContain("nothing to pay");

    expect(await endFinishedPlans(db.client, new Date("2027-02-22T00:10:00Z"))).toBe(0);
    expect(send).toHaveBeenCalledTimes(1);
  });

  it("goes by the date in the UK, not in UTC", async () => {
    const db = seed({ plan_ends_on: "2027-06-30" });
    expect(await endFinishedPlans(db.client, new Date("2027-06-30T23:30:00Z"))).toBe(1); // 00:30 on 1 July
  });

  it("ends a free trial, and calls it one", async () => {
    const db = seed({ source: "trial" });
    expect(await endFinishedPlans(db.client, new Date("2027-02-21T00:10:00Z"))).toBe(1);
    expect(row(db, "ann").status).toBe("cancelled");
    expect(send.mock.calls[0][0].subject).toBe("Your free trial has ended");
    expect(send.mock.calls[0][0].html).toContain("Your free trial of the Pro plan has ended");
  });

  it("leaves a plan with no end date alone", async () => {
    const db = seed();
    await endFinishedPlans(db.client, new Date("2030-01-01T00:00:00Z"));
    expect(row(db, "bob").status).toBe("active");
  });

  it("never ends a plan someone pays for, even with an old date on it", async () => {
    const db = seed({ source: "stripe" });
    expect(await endFinishedPlans(db.client, new Date("2030-01-01T00:00:00Z"))).toBe(0);
    expect(row(db, "ann").status).toBe("active");
  });

  it("says who wasn't told when their address can't be read", async () => {
    const db = seed();
    const from = db.client.from.bind(db.client);
    const client = { from: (t: string) => (t === "users" ? { select: () => ({ eq: () => ({ maybeSingle: async () => ({ data: null, error: { message: "down" } }) }) }) } : from(t)) };
    await expect(endFinishedPlans(client as never, new Date("2027-03-01T00:00:00Z"))).rejects.toThrow("no email to ann: down");
    expect(row(db, "ann").status).toBe("cancelled");
  });

  it("reports a failed write", async () => {
    const q: Record<string, unknown> = { then: (r: (v: unknown) => unknown) => r({ data: null, error: { message: "db down" } }) };
    for (const m of ["update", "eq", "in", "lt", "select"]) q[m] = () => q;
    await expect(endFinishedPlans({ from: () => q } as never)).rejects.toThrow("could not end finished plans: db down");
  });
});

describe("dates", () => {
  it("accepts a real day from today on", () => {
    const now = new Date("2026-12-26T12:00:00Z");
    expect(isPlanEndDate("2026-12-26", now)).toBe(true);
    expect(isPlanEndDate("2027-02-20", now)).toBe(true);
    for (const bad of ["2026-12-25", "2027-02-30", "20/02/2027", "", "2027-02-20T00:00:00Z"]) expect(isPlanEndDate(bad, now), bad).toBe(false);
  });

  it("writes a day in words, and knows the day in the UK", () => {
    expect(planEndDate("2027-06-30")).toBe("30 June 2027");
    expect(ukToday(new Date("2027-06-30T23:30:00Z"))).toBe("2027-07-01");
  });
});
