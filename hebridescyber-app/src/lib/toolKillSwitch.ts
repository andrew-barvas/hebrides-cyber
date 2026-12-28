// Per-tool kill switch (admin feature flags). An admin can globally disable
// an extended-scan tool from the panel; the worker reads the
// tool_kill_switches table (migration 055) and applies the result here,
// after the scan profile has been resolved, so a disabled tool is forced
// off on EVERY scan regardless of profile or per-scan overrides — a kill
// switch, not a preference. Kept pure and unit-testable; the worker does the
// Supabase read and feeds the rows through parseDisabledTools().

import type { SupabaseClient } from "@supabase/supabase-js";
import { EXTENDED_TOOL_NAMES, OFFENSIVE_ONLY_TOOLS, type ExtendedToolName } from "./scanProfiles";

const TOOL_NAME_SET = new Set<string>(EXTENDED_TOOL_NAMES);

export type KillSwitchRow = { tool_name: string; disabled: boolean };

/**
 * The set of tools an admin has switched off. Rows naming a tool this build
 * doesn't know are ignored (a renamed/removed tool must never silently
 * disable some other tool), and a row with disabled=false is not in the set.
 */
export function parseDisabledTools(rows: KillSwitchRow[] | null | undefined): Set<ExtendedToolName> {
  const disabled = new Set<ExtendedToolName>();
  for (const row of rows ?? []) {
    if (row.disabled && TOOL_NAME_SET.has(row.tool_name)) {
      disabled.add(row.tool_name as ExtendedToolName);
    }
  }
  return disabled;
}

/**
 * Returns a copy of the resolved tool-enable map with every disabled tool
 * forced to false. The kill switch only ever turns tools OFF — it never
 * enables one the profile didn't ask for — so a stale or over-broad switch
 * can't widen a scan's blast radius.
 */
export function applyKillSwitch(
  toolConfig: Record<ExtendedToolName, boolean>,
  disabled: Set<ExtendedToolName>
): Record<ExtendedToolName, boolean> {
  if (disabled.size === 0) return toolConfig;
  const result = { ...toolConfig };
  for (const name of disabled) result[name] = false;
  return result;
}

/**
 * One row that switches off every offensive-only tool at once (audit gap
 * G-04): the stop button for the whole offensive suite. It lives in the same
 * table as the per-tool rows, keyed by a name no tool can have.
 */
export const OFFENSIVE_ALL_SWITCH = "offensive.all";

/** True when the offensive.all row is present and set to disabled. */
export function offensiveSuiteSwitchedOff(rows: KillSwitchRow[] | null | undefined): boolean {
  return (rows ?? []).some((row) => row.tool_name === OFFENSIVE_ALL_SWITCH && row.disabled);
}

/**
 * The tools a scan must not run, from the kill-switch rows or from a failed
 * read (rows === null). A failed read keeps the passive tools running, as it
 * always has, but switches the offensive-only tools off: when we can't tell
 * whether an admin stopped them, they stay stopped.
 */
export function disabledToolsForScan(rows: KillSwitchRow[] | null): Set<ExtendedToolName> {
  if (rows === null) return new Set(OFFENSIVE_ONLY_TOOLS);
  const disabled = parseDisabledTools(rows);
  if (offensiveSuiteSwitchedOff(rows)) for (const name of OFFENSIVE_ONLY_TOOLS) disabled.add(name);
  return disabled;
}

/** Every kill-switch row, or null when the table can't be read. */
export async function loadKillSwitchRows(db: SupabaseClient): Promise<KillSwitchRow[] | null> {
  try {
    const { data, error } = await db.from("tool_kill_switches").select("tool_name, disabled");
    if (error) return null;
    return (data as KillSwitchRow[] | null) ?? [];
  } catch {
    return null;
  }
}
