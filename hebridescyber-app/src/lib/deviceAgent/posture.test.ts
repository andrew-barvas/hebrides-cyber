import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { inventorySchema, type DeviceInventory } from "./inventorySchema";
import { describePosture, evaluatePosture, nextTold, POSTURE_IDS, type StoredPosture } from "./posture";

const now = new Date("2026-12-28T12:00:00Z");
const ago = (days: number) => new Date(now.getTime() - days * 86_400_000).toISOString();
type Input = Pick<DeviceInventory, "settings" | "health" | "ports">;
const none: Input = { settings: undefined, health: undefined, ports: undefined };
const health = (over: Partial<NonNullable<Input["health"]>> = {}): Input => ({ ...none, health: { checked: true, started_at: ago(1), restart_needed: false, disks: [{ name: "/", total_mb: 1000, used_percent: 50 }], ...over } });
const ports = (...list: number[]): Input => ({ ...none, ports: { checked: true, open: list.map((port) => ({ protocol: "tcp" as const, port, program: "x" })) } });
const stateOf = (input: Input, id: string) => evaluatePosture(input, now)?.items.find((i) => i.id === id);

describe("evaluatePosture", () => {
  it("is null for an agent that sends none of it, or could read none of it", () => {
    expect(evaluatePosture(none, now)).toBeNull();
    expect(evaluatePosture({ settings: { checked: false, items: [], admins: null }, health: undefined, ports: undefined }, now)).toBeNull();
  });

  it("knows every setting the Go agent sends", () => {
    for (const os of ["windows", "linux"]) {
      const sent = inventorySchema.parse(JSON.parse(readFileSync(join(process.cwd(), "..", "agent", "internal", "collect", "testdata", `inventory-${os}.golden.json`), "utf8")));
      const got = evaluatePosture(sent, now)!;
      expect(got.items.map((i) => i.id), os).toEqual(POSTURE_IDS);
      expect(describePosture(got)!.problem_count, os).toBeGreaterThan(0);
    }
  });

  it("never turns couldn't check into good news or a problem", () => {
    const got = evaluatePosture({ ...none, settings: { checked: true, admins: null, items: [{ id: "firewall", state: "unknown", detail: "" }, { id: "from_the_future", state: "off", detail: "" }] } }, now)!;
    expect(got.items).toEqual([{ id: "firewall", state: "unknown", detail: null }]);
    expect(got).toMatchObject({ administrators: null, disks: [], open_ports: null });
  });

  it("flags a disk from 90% full, and says which", () => {
    expect(stateOf(health({ disks: [{ name: "/", total_mb: 1, used_percent: 89 }] }), "disk_space")?.state).toBe("ok");
    expect(stateOf(health({ disks: [{ name: "/", total_mb: 1, used_percent: 5 }, { name: "/srv", total_mb: 1, used_percent: 90 }] }), "disk_space")).toEqual({ id: "disk_space", state: "problem", detail: "/srv is 90% full" });
    expect(stateOf(health({ disks: [] }), "disk_space")?.state).toBe("unknown");
  });

  it("gives a waiting restart a week", () => {
    expect(stateOf(health({ restart_needed: true, started_at: ago(6) }), "restart")).toMatchObject({ state: "ok", detail: "A restart is waiting" });
    expect(stateOf(health({ restart_needed: true, started_at: ago(7) }), "restart")).toMatchObject({ state: "problem", detail: "Last started 7 days ago" });
    expect(stateOf(health({ restart_needed: false, started_at: ago(400) }), "restart")?.state).toBe("ok");
    expect(stateOf(health({ restart_needed: null }), "restart")?.state).toBe("unknown");
    expect(stateOf(health({ restart_needed: true, started_at: "" }), "restart")?.state).toBe("unknown");
  });

  it("flags services that shouldn't face other machines, not everyday ones", () => {
    expect(stateOf(ports(22, 80, 135, 443, 445, 3389), "risky_services")?.state).toBe("ok");
    expect(stateOf(ports(443, 5432, 23), "risky_services")).toEqual({ id: "risky_services", state: "problem", detail: "PostgreSQL (port 5432), Telnet (port 23)" });
    expect(evaluatePosture(ports(), now)?.open_ports).toEqual([]);
  });
});

describe("describePosture", () => {
  it("adds advice to problems only, and survives nothing or nonsense", () => {
    const got = describePosture(evaluatePosture(ports(23), now))!;
    expect(got.problem_count).toBe(1);
    expect(got.items[0].fix).toContain("127.0.0.1");
    expect(describePosture(evaluatePosture(ports(443), now))!.items[0].fix).toBeNull();
    expect([describePosture(null), describePosture({})]).toEqual([null, null]);
  });
});

describe("nextTold", () => {
  const p = (states: Partial<Record<string, string>>, used = 10): StoredPosture => ({ items: Object.entries(states).map(([id, state]) => ({ id, state, detail: null })) as StoredPosture["items"], administrators: null, started_at: null, restart_needed: null, disks: [{ name: "/", total_mb: 1, used_percent: used }], open_ports: null });
  it("tells of a problem once, and again after it was fixed", () => {
    expect(nextTold(p({ firewall: "problem" }), [])).toEqual({ told: ["firewall"], fresh: ["firewall"] });
    expect(nextTold(p({ firewall: "problem" }), ["firewall"])).toEqual({ told: ["firewall"], fresh: [] });
    expect(nextTold(p({ firewall: "ok" }), ["firewall"])).toEqual({ told: [], fresh: [] });
  });
  it("doesn't take a failed look for a fix", () => {
    expect(nextTold(p({ firewall: "unknown" }), ["firewall"]).told).toEqual(["firewall"]);
    expect(nextTold(p({}), ["firewall"]).told).toEqual(["firewall"]);
  });
  it("doesn't write daily about a disk that hovers at the limit", () => {
    expect(nextTold(p({ disk_space: "ok" }, 89), ["disk_space"]).told).toEqual(["disk_space"]);
    expect(nextTold(p({ disk_space: "ok" }, 84), ["disk_space"]).told).toEqual([]);
  });
});
