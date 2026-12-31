// What a tester is told about an engagement they are assigned to: enough to test
// inside the agreed limits. Never the customer's account or address, who signed, the
// contract, or any other engagement. Built from named fields, so a column added
// to engagements later doesn't reach a tester by itself.
import type { Assignment } from "./engagementStaff";
import { pausesOn, type Pause } from "./engagementPauseRules";
import { testingAllowedNow } from "./engagementStatus";
import type { EngagementContact, EngagementRow, EngagementView } from "./engagements";

export const NEEDS_TWO_STEP = "Sign in with two-step sign-in to open this page.";

export type TesterEngagement = Pick<EngagementRow, "id" | "reference" | "customer_name" | "state" | "scan_profile" | "window_start" | "window_end" | "max_requests_per_second"> & { yourAccessEnds: string; mayOpenSecrets: boolean };
export type TesterView = {
  engagement: TesterEngagement;
  scope: Array<{ host: string; included: boolean; takenOutAt: string | null }>;
  contacts: Array<Pick<EngagementContact, "kind" | "name" | "role" | "email" | "phone">>;
  testingWindows: Array<{ starts_at: string; ends_at: string }>;
  /** Whose pause is in force, since when and why. */
  pauses: Pause[];
  /** Why nothing may be tested at this moment, or null when it may. */
  notNow: string | null;
};

export function testerEngagement(e: EngagementRow, a: Assignment): TesterEngagement {
  // It ends with the engagement when that is sooner.
  const ends = e.expires_at && Date.parse(e.expires_at) < Date.parse(a.ends_at) ? e.expires_at : a.ends_at;
  return { id: e.id, reference: e.reference, customer_name: e.customer_name, state: e.state, scan_profile: e.scan_profile, window_start: e.window_start, window_end: e.window_end, max_requests_per_second: e.max_requests_per_second ?? null, yourAccessEnds: ends, mayOpenSecrets: a.may_open_secrets };
}

export function testerView(view: EngagementView, a: Assignment, now = new Date()): TesterView {
  const allowed = testingAllowedNow(view.engagement, view.testingWindows, now);
  return {
    engagement: testerEngagement(view.engagement, a),
    scope: view.scope.map(({ host, included, takenOut }) => ({ host, included, takenOutAt: takenOut?.at ?? null })),
    contacts: view.contacts.filter((c) => c.kind !== "authoriser").map(({ kind, name, role, email, phone }) => ({ kind, name, role, email, phone })),
    testingWindows: view.testingWindows.map(({ starts_at, ends_at }) => ({ starts_at, ends_at })),
    pauses: pausesOn(view.engagement),
    notNow: !allowed.allowed ? allowed.why : view.engagement.state !== "in_window" ? "Testing hasn't been opened yet" : null,
  };
}
