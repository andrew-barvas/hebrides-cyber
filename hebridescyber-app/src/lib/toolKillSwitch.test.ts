import { describe, it, expect } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import {
  parseDisabledTools,
  applyKillSwitch,
  disabledToolsForScan,
  loadKillSwitchRows,
  offensiveSuiteSwitchedOff,
  OFFENSIVE_ALL_SWITCH,
} from "./toolKillSwitch";
import { EXTENDED_TOOL_NAMES, OFFENSIVE_ONLY_TOOLS, resolveToolConfig, type ExtendedToolName } from "./scanProfiles";

describe("parseDisabledTools", () => {
  it("collects only rows that are both known tools and disabled", () => {
    const set = parseDisabledTools([
      { tool_name: "nuclei", disabled: true },
      { tool_name: "zap", disabled: false },
      { tool_name: "sqlmap", disabled: true },
    ]);
    expect([...set].sort()).toEqual(["nuclei", "sqlmap"]);
  });

  it("ignores unknown tool names (a renamed/removed tool never disables another)", () => {
    const set = parseDisabledTools([
      { tool_name: "not_a_tool", disabled: true },
      { tool_name: "nuclei", disabled: true },
    ]);
    expect([...set]).toEqual(["nuclei"]);
  });

  it("returns an empty set for null/undefined/empty input", () => {
    expect(parseDisabledTools(null).size).toBe(0);
    expect(parseDisabledTools(undefined).size).toBe(0);
    expect(parseDisabledTools([]).size).toBe(0);
  });
});

describe("applyKillSwitch", () => {
  it("forces every disabled tool to false and leaves the rest untouched", () => {
    const base = resolveToolConfig("full");
    const out = applyKillSwitch(base, new Set<ExtendedToolName>(["nuclei"]));
    expect(out.nuclei).toBe(false);
    expect(out.zap).toBe(base.zap); // a non-disabled tool keeps its profile value
  });

  it("returns the same object reference when nothing is disabled (no needless copy)", () => {
    const base = resolveToolConfig("full");
    expect(applyKillSwitch(base, new Set())).toBe(base);
  });

  it("never enables a tool the profile had off", () => {
    const safe = resolveToolConfig("safe"); // everything false
    const out = applyKillSwitch(safe, new Set<ExtendedToolName>(["nuclei", "zap"]));
    for (const name of EXTENDED_TOOL_NAMES) expect(out[name]).toBe(false);
  });

  it("does not mutate the input config", () => {
    const base = resolveToolConfig("full");
    const before = base.nuclei;
    applyKillSwitch(base, new Set<ExtendedToolName>(["nuclei"]));
    expect(base.nuclei).toBe(before);
  });
});

describe("the offensive.all switch and an unreadable table (audit gap G-04)", () => {
  const offensive = [...OFFENSIVE_ONLY_TOOLS].sort();

  it("switches every offensive-only tool off, and nothing else, when the table can't be read", () => {
    expect([...disabledToolsForScan(null)].sort()).toEqual(offensive);
  });

  it("switches every offensive-only tool off when offensive.all is disabled", () => {
    const set = disabledToolsForScan([{ tool_name: OFFENSIVE_ALL_SWITCH, disabled: true }, { tool_name: "nuclei", disabled: true }]);
    expect([...set].sort()).toEqual([...offensive, "nuclei"].sort());
  });

  it("leaves the offensive tools alone when offensive.all is present but enabled", () => {
    expect([...disabledToolsForScan([{ tool_name: OFFENSIVE_ALL_SWITCH, disabled: false }])]).toEqual([]);
    expect(offensiveSuiteSwitchedOff([{ tool_name: OFFENSIVE_ALL_SWITCH, disabled: false }])).toBe(false);
    expect(offensiveSuiteSwitchedOff(null)).toBe(false);
  });

  it("is not a tool name, so parseDisabledTools alone never reads it", () => {
    expect([...parseDisabledTools([{ tool_name: OFFENSIVE_ALL_SWITCH, disabled: true }])]).toEqual([]);
    expect((EXTENDED_TOOL_NAMES as readonly string[]).includes(OFFENSIVE_ALL_SWITCH)).toBe(false);
  });

  const db = (answer: () => Promise<unknown>) =>
    ({ from: () => ({ select: answer }) }) as unknown as SupabaseClient;

  it("loadKillSwitchRows answers null for an error answer or a throw, and the rows otherwise", async () => {
    await expect(loadKillSwitchRows(db(async () => ({ data: null, error: { message: "boom" } })))).resolves.toBeNull();
    await expect(loadKillSwitchRows(db(async () => { throw new Error("network"); }))).resolves.toBeNull();
    await expect(loadKillSwitchRows(db(async () => ({ data: null, error: null })))).resolves.toEqual([]);
    const rows = [{ tool_name: "nuclei", disabled: true }];
    await expect(loadKillSwitchRows(db(async () => ({ data: rows, error: null })))).resolves.toEqual(rows);
  });
});
