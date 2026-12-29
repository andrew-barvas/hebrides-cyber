// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fakeDb, type FakeDb } from "@/__tests__/helpers/fakeDb";
import { postureNotice, sendPostureAlerts } from "./postureAlerts";
import type { StoredPosture } from "./posture";

const now = new Date("2026-12-28T08:00:00.000Z");
const ago = (days: number) => new Date(now.getTime() - days * 86_400_000).toISOString();
const posture = (firewall: string, extra: Record<string, string> = {}): StoredPosture => ({
  items: Object.entries({ firewall, ...extra }).map(([id, state]) => ({ id, state, detail: state === "problem" ? "Seen off" : null })) as StoredPosture["items"],
  administrators: 1, started_at: null, restart_needed: null, disks: [], open_ports: [],
});

describe("sendPostureAlerts", () => {
  let db: FakeDb;
  const deliver = vi.fn();
  const run = () => sendPostureAlerts(db as unknown as SupabaseClient, { deliver, now });
  const device = (id: string, over = {}) => ({ id, owner: "pro", name: `PC ${id}`, last_seen_at: ago(0), revoked_at: null, posture: posture("problem"), posture_told: "", ...over });
  const told = (id: string) => db.tables.agent_devices.find((d) => d.id === id)!.posture_told;
  const seed = (...devices: Record<string, unknown>[]) => {
    db = fakeDb({
      agent_devices: devices,
      subscriptions: [{ owner: "pro", plan: "pro", status: "active" }, { owner: "basic", plan: "basic", status: "active" }],
      users: [{ id: "pro", email: "p@x.test", is_admin: false }, { id: "basic", email: "b@x.test", is_admin: false }],
    });
  };
  beforeEach(() => {
    deliver.mockReset().mockResolvedValue({ delivered: true, errors: [] });
  });

  it("notes what a new device already has without an email", async () => {
    seed(device("a", { posture_told: null }));
    expect(await run()).toEqual({ devices: 0, sent: 0, errors: [] });
    expect(told("a")).toBe("firewall");
    expect(deliver).not.toHaveBeenCalled();
  });

  it("tells the owner once when a protection goes off, and again after it was put right", async () => {
    seed(device("a"));
    expect(await run()).toEqual({ devices: 1, sent: 1, errors: [] });
    expect(deliver.mock.calls[0][3]).toMatchObject({ kind: "device_protection", subject: "PC a: The firewall is off", lines: ["PC a: The firewall is off. Seen off"] });
    await run();
    expect(deliver).toHaveBeenCalledTimes(1);
    db.tables.agent_devices[0].posture = posture("ok");
    await run();
    expect([deliver.mock.calls.length, told("a")]).toEqual([1, ""]);
    db.tables.agent_devices[0].posture = posture("problem");
    expect((await run()).sent).toBe(1);
  });

  it("puts several devices in one email", async () => {
    seed(device("a"), device("b", { posture: posture("problem", { antivirus: "problem" }) }));
    expect(await run()).toMatchObject({ devices: 2, sent: 1 });
    expect(deliver.mock.calls[0][3]).toMatchObject({ subject: "2 of your devices need attention" });
    expect(deliver.mock.calls[0][3].lines).toHaveLength(3);
  });

  it("leaves out old reports, revoked devices, old agents and plans without the agent", async () => {
    seed(device("old", { last_seen_at: ago(4) }), device("gone", { revoked_at: ago(1) }), device("mac", { posture: null }), device("b", { owner: "basic" }));
    expect(await run()).toEqual({ devices: 0, sent: 0, errors: [] });
    expect(["old", "gone", "mac", "b"].map(told)).toEqual(["", "", "", ""]);
  });

  it("respects the switch", async () => {
    seed(device("a"));
    db.tables.subscriptions[0].alerts_off = ["device_protection"];
    await run();
    expect([deliver.mock.calls.length, told("a")]).toEqual([0, ""]);
  });

  it("tries again tomorrow when it couldn't be delivered, and names nobody in its errors", async () => {
    seed(device("a"));
    deliver.mockRejectedValue(new Error("boom p@x.test"));
    const got = await run();
    expect(got.errors).toHaveLength(1);
    expect(got.errors[0]).not.toContain("p@x.test");
    expect(told("a")).toBe("");
  });

  it("does nothing before the migration, and fails loudly on any other read error", async () => {
    seed();
    db.failing.agent_devices = { code: "42703", message: "column agent_devices.posture does not exist" };
    expect(await run()).toEqual({ devices: 0, sent: 0, errors: [] });
    db.failing.agent_devices = { message: "down" };
    await expect(run()).rejects.toThrow("down");
  });

  it("escapes what a device calls itself", () => {
    const n = postureNotice([{ name: "<b>x</b>", posture: posture("problem"), fresh: ["firewall"] }], "https://x.test");
    expect(n.html).not.toContain("<b>x</b>");
  });
});
