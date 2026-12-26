// What each person may do with one scan: the owner, and each role on the
// owner's team (teamAccess.ts). The scan page shows only what's here, so
// nobody is offered a button that refuses them. The routes still decide for
// themselves; scanRights.contract.test.ts runs them as every role and fails
// when this and they disagree. Pure.
import { roleCanAct } from "./teamAccess";

/** acting: also a team admin or developer. owner: only the account the scan belongs to. */
const NEEDS = {
  replay: "acting",
  cancel: "acting",
  recheck: "acting",
  triage: "acting",
  ticket: "acting",
  benchmark: "acting",
  download: "owner",
  ai_fix: "owner",
  fix_pr: "owner",
  share: "owner",
  screenshots: "owner",
  profile: "owner",
  // The route lets an acting role make one, but the plan belongs to the owner and the list
  // shows only the caller's own, so they could never see or withdraw it again.
  fix_plan: "owner",
} as const;

export type ScanAction = keyof typeof NEEDS;
export const SCAN_ACTIONS = Object.keys(NEEDS) as ScanAction[];

export function scanActions(role: string | null): ScanAction[] {
  return SCAN_ACTIONS.filter((a) => role === "owner" || (NEEDS[a] === "acting" && roleCanAct(role)));
}

export type ScanRights = {
  role: string;
  ownerEmail: string | null;
  actions: ScanAction[];
  /** The owner has a tracker connected, which is the one a ticket would go to. */
  ticketing: boolean;
};
