import { describe, expect, it } from "vitest";
import { isFreeTierExhausted } from "./freeTier";
import { memoryDb } from "./threatWatch/testDb";

const job = (id: string, status: string, scan_id: string | null = null, owner = "o1") => ({ id, owner, status, scan_id, target_url: "https://shop.test" });
const used = (scan_jobs: object[], scans: object[] = [], subscriptions: object[] = []) =>
  isFreeTierExhausted(memoryDb({ users: [{ id: "o1", is_admin: false }], subscriptions, scans, scan_jobs } as never).client, "o1");

// Deleting a scan leaves its job behind with no scan_id (008: on delete set null).
describe("the free scan, after a scan is deleted", () => {
  it("stays used up when the finished scan was deleted", async () => {
    expect(await used([job("j1", "completed")])).toBe(true);
  });

  it("stays used up when it was deleted before it ran", async () => {
    expect(await used([job("j1", "pending")])).toBe(true);
  });

  it("isn't charged for a failed one, but still counts it as a start", async () => {
    expect(await used([job("j1", "failed")])).toBe(false);
    expect(await used([job("j1", "failed"), job("j2", "failed"), job("j3", "failed")])).toBe(true);
  });

  it("counts a scan that is still there once, and never another account's", async () => {
    expect(await used([job("j1", "failed", "s1"), job("j2", "failed", "s2")], [{ id: "s1", owner: "o1", status: "failed" }, { id: "s2", owner: "o1", status: "failed" }])).toBe(false);
    expect(await used([job("j1", "completed", null, "o2")])).toBe(false);
  });

  it("doesn't matter on a paid plan", async () => {
    expect(await used([job("j1", "completed")], [], [{ owner: "o1", status: "active" }])).toBe(false);
  });
});
