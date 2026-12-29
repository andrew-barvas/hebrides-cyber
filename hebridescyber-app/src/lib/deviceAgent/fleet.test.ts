import { describe, expect, it } from "vitest";
import { summariseFleet, summariseProtection, type FleetDevice } from "./fleet";

const device = (status: string, family: string | null, ...overdue: string[]): FleetDevice => ({ status, os: { family }, evaluation: { overdue: overdue.map((key) => ({ key, title: `Update ${key}` })) } });

describe("summariseProtection", () => {
  const posture = (...ids: string[]) => ({ items: ids.map((id) => ({ id, label: id, state: "problem", detail: null, fix: null })) }) as FleetDevice["posture"];
  it("ranks problems by devices, from recent reports that include them", () => {
    const got = summariseProtection([
      { ...device("passes", "windows"), posture: posture("firewall") },
      { ...device("unknown", "windows"), posture: posture("firewall", "disk_space") },
      { ...device("stale", "windows"), posture: posture("antivirus") },
      device("passes", "macos"),
    ]);
    expect(got.reporting).toBe(2);
    expect(got.problems.map((p) => [p.id, p.devices])).toEqual([["firewall", 2], ["disk_space", 1]]);
  });
});

describe("summariseFleet", () => {
  it("never counts a silent, lapsed or new device as meeting the rule", () => {
    const { total } = summariseFleet(["passes", "stale", "never_reported", "token_expired", "unknown"].map((s) => device(s, "linux")));
    expect(total).toEqual({ passes: 1, at_risk: 0, fails: 0, no_evidence: 4 });
  });

  it("groups by operating system, largest first", () => {
    const { byOs } = summariseFleet([device("passes", "linux"), device("fails", "windows"), device("at_risk", "windows"), device("never_reported", null)]);
    expect(byOs.map((o) => [o.os, o.devices])).toEqual([["Windows", 2], ["Linux", 1], ["Not reported yet", 1]]);
  });

  it("ranks overdue updates by how many devices need them, once each, ignoring old reports", () => {
    const { topUpdates, updatesOverdue } = summariseFleet([device("fails", "windows", "a", "b", "b"), device("fails", "windows", "b"), device("stale", "windows", "a", "c")]);
    expect(topUpdates.map((u) => [u.key, u.devices])).toEqual([["b", 2], ["a", 1]]);
    expect(updatesOverdue).toBe(2);
  });
});
