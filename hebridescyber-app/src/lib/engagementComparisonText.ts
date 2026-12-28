// The shape and the words of a comparison between two tests, with nothing from
// the server, so any screen can use them (engagementComparison.ts makes one).
import type { FindingSeverity } from "./findingsView";

export const NOTE_TEXT = {
  none: "",
  came_back: "It was shown to be fixed last time, and is back",
  new_system: "This system wasn't in the last test",
  listed_before: "The last report listed it, but didn't confirm it",
  by_hand: "Found by our testers. The other report may describe it under another title",
  fixed: "",
  found_and_fixed: "Found in this test, and since shown to be fixed",
  not_in_scope: "This system wasn't in this test, so we don't know",
  not_tested: "Not tested this time, so we don't know",
  not_confirmed: "Seen again, but not confirmed",
  false_positive: "Looked at again and judged a false alarm",
  not_reported: "Not in this report. That alone doesn't show it's fixed",
} as const;

export type ComparedFinding = { host: string; title: string; severity: FindingSeverity; note: keyof typeof NOTE_TEXT };
export type Comparison = { previous: { id: string; reference: string }; still: ComparedFinding[]; new: ComparedFinding[]; gone: ComparedFinding[] };

export const isFixed = (f: ComparedFinding) => f.note === "fixed" || f.note === "found_and_fixed";
