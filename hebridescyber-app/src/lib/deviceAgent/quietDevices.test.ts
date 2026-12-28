// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fakeDb, type FakeDb } from "@/__tests__/helpers/fakeDb";
import { isNewlyQuiet, quietNotice, sendQuietDeviceNotices } from "./quietDevices";

const now = new Date("2026-12-26T08:00:00.000Z");
const ago = (days: number) => new Date(now.getTime() - days * 86_400_000).toISOString();

describe("isNewlyQuiet", () => {
  it("waits for 14 days, and counts one silence once", () => {
    expect(isNewlyQuiet({ last_seen_at: ago(13.9), quiet_notified_for: null }, now)).toBe(false);
    expect(isNewlyQuiet({ last_seen_at: ago(14), quiet_notified_for: null }, now)).toBe(true);
    // The same moment, as the database and the browser each write it.
    expect(isNewlyQuiet({ last_seen_at: "2026-12-01T00:00:00+00:00", quiet_notified_for: "2026-12-01T00:00:00.000Z" }, now)).toBe(false);
    expect(isNewlyQuiet({ last_seen_at: ago(15), quiet_notified_for: ago(60) }, now)).toBe(true);
  });
});

describe("sendQuietDeviceNotices", () => {
  let db: FakeDb;
  const deliver = vi.fn();
  const run = (at = now) => sendQuietDeviceNotices(db as unknown as SupabaseClient, { deliver, now: at });
  const device = (id: string, owner: string, days: number, extra = {}) => ({ id, owner, name: `PC ${id}`, last_seen_at: ago(days), quiet_notified_for: null, revoked_at: null, ...extra });
  const find = (id: string) => db.tables.agent_devices.find((d) => d.id === id)!;

  beforeEach(() => {
    deliver.mockReset().mockResolvedValue({ delivered: true, errors: [] });
    db = fakeDb({
      agent_devices: [device("a", "pro", 20), device("b", "pro", 3), device("c", "pro", 40, { revoked_at: ago(1) }), device("d", "basic", 20)],
      subscriptions: [{ owner: "pro", plan: "pro", status: "active" }, { owner: "basic", plan: "basic", status: "active" }],
      users: [{ id: "pro", email: "p@x.test", is_admin: false }, { id: "basic", email: "b@x.test", is_admin: false }],
    });
  });

  it("tells the owner once, about the quiet device only", async () => {
    expect(await run()).toEqual({ quiet: 1, sent: 1, errors: [] });
    expect(deliver.mock.calls[0][3].lines).toEqual(["PC a: last reported on 6 December 2026"]);
    expect(await run(new Date(now.getTime() + 86_400_000))).toEqual({ quiet: 0, sent: 0, errors: [] });
    expect(deliver).toHaveBeenCalledTimes(1);
  });

  it("tells them again when it reports and goes quiet a second time", async () => {
    await run();
    find("a").last_seen_at = ago(-1);
    expect((await run(new Date(Date.parse(ago(-10))))).sent).toBe(0);
    find("b").last_seen_at = ago(-15); // so only "a" can be the reason for an email
    expect((await run(new Date(Date.parse(ago(-16))))).sent).toBe(1);
    expect(deliver.mock.calls[1][3].lines).toEqual(["PC a: last reported on 27 December 2026"]);
  });

  it("puts several in one email", async () => {
    db.tables.agent_devices.push(device("e", "pro", 15));
    expect(await run()).toMatchObject({ quiet: 2, sent: 1 });
    expect(deliver.mock.calls[0][3].subject).toBe("2 of your devices have stopped reporting");
  });

  it("says nothing on a plan without the agent, whose reports we may have refused", async () => {
    await run();
    expect(deliver.mock.calls.map((c) => c[1].ownerId)).toEqual(["pro"]);
    expect(find("d").quiet_notified_for).toBeNull();
  });

  it("claims nothing for an account that switched these off", async () => {
    db.tables.subscriptions[0].alerts_off = ["quiet_devices"];
    expect(await run()).toEqual({ quiet: 0, sent: 0, errors: [] });
    expect(find("a").quiet_notified_for).toBeNull();
  });

  it("tries again tomorrow when it couldn't be delivered, and names nobody in its errors", async () => {
    deliver.mockResolvedValue({ delivered: false, errors: ["email failed: p@x.test refused"] });
    const got = await run();
    expect(got.sent).toBe(0);
    expect(got.errors.join()).not.toContain("p@x.test");
    expect(find("a").quiet_notified_for).toBeNull();
    deliver.mockRejectedValue(new Error("boom p@x.test"));
    expect((await run()).errors.join()).not.toContain("p@x.test");
    expect(find("a").quiet_notified_for).toBeNull();
  });

  it("does nothing before the migration, and fails loudly on any other read error", async () => {
    db.failing.agent_devices = { code: "42703", message: "column agent_devices.quiet_notified_for does not exist" };
    expect(await run()).toEqual({ quiet: 0, sent: 0, errors: [] });
    db.failing.agent_devices = { message: "down" };
    await expect(run()).rejects.toThrow("down");
    delete db.failing.agent_devices;
    db.failing.subscriptions = { message: "down" };
    expect((await run()).errors).toEqual(Array(2).fill("an account's plan could not be read")); // one for each account
  });
});

it("escapes the device's name, which its owner typed", () => {
  const n = quietNotice([{ name: "<img src=x>", last_seen_at: ago(20) }], "https://www.hebridescyber.co.uk");
  expect(n.html).not.toContain("<img");
  expect(n.html).toContain("&lt;img");
});
