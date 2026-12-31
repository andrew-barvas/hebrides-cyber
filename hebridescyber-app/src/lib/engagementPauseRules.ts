// Is a test paused, by whom and why (migration 193)? Pure, and safe in a page.
import type { EngagementState } from "./exploitability/types";

export type PauseColumns = { customer_paused_at?: string | null; customer_pause_reason?: string | null; team_paused_at?: string | null; team_pause_reason?: string | null };
export type Pause = { by: "customer" | "team"; at: string; reason: string | null };

/** Only a test that is authorised or running can be paused. */
export const isTestable = (state: EngagementState): boolean => state === "authorised" || state === "in_window";

export const isPaused = (e: PauseColumns): boolean => Boolean(e.customer_paused_at || e.team_paused_at);

/** The pauses in force. None once the test is over: there is nothing left to hold. */
export function pausesOn(e: PauseColumns & { state: EngagementState }): Pause[] {
  if (!isTestable(e.state)) return [];
  const all: Pause[] = [];
  if (e.customer_paused_at) all.push({ by: "customer", at: e.customer_paused_at, reason: e.customer_pause_reason ?? null });
  if (e.team_paused_at) all.push({ by: "team", at: e.team_paused_at, reason: e.team_pause_reason ?? null });
  return all;
}

/** What a pause does, wherever we say so. The worker holds to it (offensiveGate.ts, offensiveWatchdog.ts, engagementHold.ts). */
export const PAUSE_EFFECT =
  "Any test running on these systems ends within about half a minute, and none starts until testing is restarted. The authorisations stay in place, and the agreed dates don't move. Routine scans that only look at your sites carry on.";
