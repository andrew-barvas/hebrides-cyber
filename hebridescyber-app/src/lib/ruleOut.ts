// Ruling out what a scanner reported (migration 213). Every result gets an answer:
// confirmed, or ruled out for one of these reasons by someone we can name. The
// customer is told how many and why, never which or what we wrote about them.
// Pure, and safe to use in the browser.

export const RULE_OUT_REASONS = ["false_alarm", "duplicate", "not_a_problem", "not_reproduced"] as const;
export type RuleOutReason = (typeof RULE_OUT_REASONS)[number];

export const RULE_OUT_LABEL: Record<RuleOutReason, string> = {
  false_alarm: "False alarm",
  duplicate: "Already covered by another finding",
  not_a_problem: "Not a security problem",
  not_reproduced: "Couldn't be reproduced",
};
const COUNTED: Record<RuleOutReason, [one: string, many: string]> = {
  false_alarm: ["false alarm", "false alarms"],
  duplicate: ["already covered by another finding", "already covered by another finding"],
  not_a_problem: ["not a security problem", "not security problems"],
  not_reproduced: ["that couldn't be reproduced", "that couldn't be reproduced"],
};

export const isSerious = (severity: string): boolean => severity === "critical" || severity === "high";

/** By the worst it has ever been marked, so lowering it first doesn't get round the second person. */
export const needsSecondLook = (f: { severity: string; worst_severity?: string | null }, twoPeople: boolean): boolean => twoPeople && (isSerious(f.severity) || isSerious(f.worst_severity ?? ""));

/** Where an answer has got to. Null: nobody has said anything yet. */
export type RuleOutStage = "suggested" | "waiting" | "done";
export function ruleOutStage(f: { status: string; rule_out_reason?: string | null; rule_out_by?: string | null }): RuleOutStage | null {
  if (f.status === "ruled_out") return "done";
  if (f.status !== "draft" || !f.rule_out_reason) return null;
  return f.rule_out_by ? "waiting" : "suggested";
}
/** What our own pages are sent about it. */
export type RuleOutShown = { stage: RuleOutStage; reason: RuleOutReason; note: string; at: string | null; mine: boolean; suggestedBy: string | null; by: string | null; agreedBy: string | null };

/** Kept on the report when it is published. `open`: neither confirmed nor ruled out. */
export type ScannerResults = { total: number; confirmed: number; ruled_out: Record<RuleOutReason, number>; withdrawn: number; information: number; open: number };

type Result = { host: string; check_id: string; severity: string };
type Finding = Result & { status: string; source?: string; rule_out_reason?: string | null };
type Item = Result & { included: boolean; outcome: string };
const keyOf = (r: Result) => `${r.host} ${r.check_id}`;

/** `scanned` is everything the window's scans reported, brought in or not. */
export function countScannerResults({ findings, items, scanned }: { findings: readonly Finding[]; items: readonly Item[]; scanned: readonly Result[] }): ScannerResults {
  const byHand = new Set(findings.filter((f) => f.source === "manual").map(keyOf));
  const found = new Map(findings.map((f) => [keyOf(f), f]));
  const reported = new Map(items.map((i) => [keyOf(i), i]));
  const all = new Map([...scanned, ...items, ...findings].map((r) => [keyOf(r), r]));
  const counts: ScannerResults = { total: 0, confirmed: 0, ruled_out: { false_alarm: 0, duplicate: 0, not_a_problem: 0, not_reproduced: 0 }, withdrawn: 0, information: 0, open: 0 };
  for (const [key, { severity }] of all) {
    if (byHand.has(key)) continue;
    counts.total++;
    const finding = found.get(key);
    const item = reported.get(key);
    const settled = finding && finding.status !== "draft" ? finding.status : item?.included && item.outcome === "confirmed" ? "confirmed" : null;
    if (settled === "confirmed" || settled === "withdrawn") counts[settled]++;
    else if (settled === "ruled_out") counts.ruled_out[finding!.rule_out_reason as RuleOutReason]++;
    else if (severity === "info") counts.information++;
    else counts.open++;
  }
  return counts;
}

/** What the customer reads: a line, and the reasons when any were ruled out. Nothing for a report published before this was counted. */
export function scannerResultsText(r: ScannerResults | null | undefined): string[] {
  if (!r || r.total === 0) return [];
  const ruledOut = RULE_OUT_REASONS.reduce((n, reason) => n + r.ruled_out[reason], 0);
  const results = `${r.total} ${r.information + r.open > 0 ? "" : "scanner "}result${r.total === 1 ? "" : "s"}`;
  const parts = [`${r.confirmed} confirmed`, `${ruledOut} ruled out`, ...(r.withdrawn ? [`${r.withdrawn} withdrawn`] : []), ...(r.information ? [`${r.information} for information only`] : []), ...(r.open ? [`${r.open} neither confirmed nor ruled out`] : [])];
  const reasons = RULE_OUT_REASONS.filter((reason) => r.ruled_out[reason] > 0).map((reason) => `${r.ruled_out[reason]} ${COUNTED[reason][r.ruled_out[reason] === 1 ? 0 : 1]}`);
  return [`${r.information + r.open > 0 ? "Scanners reported" : "We checked"} ${results}: ${parts.join(", ")}.`, ...(reasons.length ? [`Ruled out: ${reasons.join(", ")}.`] : [])];
}
