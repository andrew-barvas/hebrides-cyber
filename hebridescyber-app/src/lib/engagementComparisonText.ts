// The shape and the words of a comparison between two tests, with nothing from
// the server, so any screen can use them (engagementComparison.ts makes one).
import type { FindingSeverity } from "./findingsView";

export type ComparedFinding = {
  host: string;
  title: string;
  severity: FindingSeverity;
  note: "none" | "came_back" | "new_system" | "fixed" | "not_in_scope" | "not_tested" | "not_found";
};
export type Comparison = { previous: { id: string; reference: string }; still: ComparedFinding[]; new: ComparedFinding[]; gone: ComparedFinding[] };

export const NOTE_TEXT: Record<ComparedFinding["note"], string> = {
  none: "",
  came_back: "It was shown to be fixed last time, and is back",
  new_system: "This system wasn't in the last test",
  fixed: "Shown to be fixed",
  not_in_scope: "This system wasn't in this test, so we don't know",
  not_tested: "Not tested this time, so we don't know",
  not_found: "Not found this time",
};
