// What a careful reviewer would send back before an engagement report goes to the
// customer. "Must fix" stops publishing; "worth a look" is shown and can be passed.
//
// Two rules decide which is which:
// - A must-fix can always be put right from where the report stands. A closed
//   engagement's findings and test log can't change any more, so what depends on
//   them is only worth a look by then. Otherwise a report taken back to draft for
//   a correction could never reach its customer again.
// - Anything read out of ordinary sentences that could fairly mean something else
//   is only worth a look. An alarm people learn to ignore is worse than none.
//
// Pure except for loadCheckInput. A failed read is a failure to check, never a pass.
import type { SupabaseClient } from "@supabase/supabase-js";
import { scoreCvss } from "./cvss";
import { checklistProblem } from "./engagementChecklist";
import { loadChecklist, type StoredTest } from "./engagementChecklistStore";
import { coverageProblem, type CoverageEntry } from "./engagementCoverage";
import { loadLeftovers, type Leftover } from "./engagementLeftovers";
import { MAX_IMPORTED, canRecordProgress, countEntries, loadCoverage, loadLiveFindings, type LiveFinding, type Loaded } from "./engagementProgress";
import { REPORT_ANCHORS, publishProblem } from "./engagementReportRules";
import { MAX_REPORT_ITEMS, NO_WINDOW_ERROR, loadEngagementFindings } from "./engagementReports";
import { reportScreenshots } from "./engagementScreenshots";
import type { EngagementRow } from "./engagements";
import type { EngagementState } from "./exploitability/types";
import { SEVERITIES } from "./findingsView";
import { isSerious } from "./ruleOut";
import { holdsSecret } from "./secretText";

export type CheckRule =
  | "not_ready"
  | "test_areas"
  | "incomplete"
  | "missing_finding"
  | "left_out"
  | "withdrawn"
  | "ruled_out"
  | "out_of_date"
  | "unanswered"
  | "drafts"
  | "not_tested"
  | "cvss_band"
  | "placeholder"
  | "secret"
  | "out_of_scope"
  | "promise"
  | "count"
  | "starting_summary"
  | "limits"
  | "empty_log"
  | "left_behind";

/** `to` is the id of the element on the engagement's admin page that needs changing. */
export type Problem = { rule: CheckRule; text: string; to: string; key: string };
export type ReportCheck = { must_fix: Problem[]; worth_a_look: Problem[] };

export type CheckItem = {
  id: string;
  host: string;
  check_id: string;
  severity: string;
  title: string;
  included: boolean;
  outcome: string;
  evidence: string;
  business_impact: string;
  remediation: string;
  analyst_note: string;
  cvss_vector: string | null;
  retest_status: string;
  /** Screenshots on it that still exist. A deleted one shows nothing. */
  pictures?: number;
};
export type CheckFinding = Pick<LiveFinding, "id" | "host" | "check_id" | "severity" | "title" | "status" | "cvss_vector" | "evidence" | "business_impact" | "remediation" | "updated_at"> & Partial<Pick<LiveFinding, "source" | "rule_out_reason" | "rule_out_by">>;
export type CheckInput = {
  state: EngagementState;
  windowStart: string | null;
  /** The evidence was deleted on its agreed date, so its absence is expected. */
  evidenceDeleted: boolean;
  reportId: string;
  /** When it was first drafted. A later rebuild isn't recorded anywhere we can rely on. */
  reportCreatedAt: string | null;
  summary: string;
  /** Every item, left out or not. */
  items: CheckItem[];
  findings: CheckFinding[];
  coverage: CoverageEntry[];
  /** The tests recorded under those areas (engagementChecklist.ts). */
  checklist: StoredTest[];
  logEntries: number;
  /** What we added to the customer's systems (engagementLeftovers.ts). */
  leftovers: Leftover[];
  /** Everything the window's scans reported on the agreed systems, brought in or not. */
  scanned: Array<{ host: string; check_id: string; severity: string; title: string }>;
  /** Every system the engagement has listed, removed ones included. */
  scope: Array<{ host: string; included: boolean; removed_at: string | null; taken_out_at?: string | null }>;
};

const FIELDS = [
  ["evidence", "evidence"],
  ["business_impact", "why it matters"],
  ["remediation", "how to fix it"],
  ["analyst_note", "the engineer's note"],
] as const;

const blank = (text: string) => !/[\p{L}\p{N}]/u.test(text) || /^\W*(?:n\/?a|none|nil|tbc|tbd|todo)\W*$/i.test(text);

// TODO and the like, but not when a finding is about one: quoted, or "TODO comments".
const UNFINISHED = /(?<!["'“‘`-]\s?)\b(?:TODO|TBC|TBD|FIXME)\b(?!["'”’`]|\s+(?:comment|note|marker)s?\b)/;
/** Left by the finding library (findingLibrary.ts), or typed as a gap to fill. */
const GAP = /\[(?:the system|an email address|(?:insert|client|customer|company)\b[^\]\n]{0,60})\]/i;
const unfinished = (text: string) => UNFINISHED.test(text) || GAP.test(text) || /\blorem ipsum\b/i.test(text);

const sentences = (text: string) => text.split(/(?<=[.!?])\s+|\r?\n/).filter((s) => s.trim());
const DENIED = /\b(?:not|never|no|none|nobody|nothing|cannot|without|whether)\b|n['’]t\b/i;
const SECURE = /\b(?:fully|completely|totally|entirely|absolutely|100\s?%)\s+secure\b|\b(?:un-?hackable|hack-?proof)\b|\bwe\s+(?:can\s+)?(?:guarantee|certify)\b/i;
const SAFE = /\b(?:fully|completely|totally|entirely|absolutely|100\s?%)\s+(?:safe|protected)\b|\bguaranteed\s+(?:to\s+be\s+)?(?:secure|safe|protected)\b/i;
const MAYBE_PROMISE = /\bguarantee[ds]?\b|\bcertif(?:y|ies|ied)\b|\bno\s+(?:(?:security|known|remaining|other)\s+)*(?:vulnerabilities|weaknesses|flaws)\b(?!\s+(?:(?:were|was|have been)\s+)?(?:found|seen|identified|recorded|confirmed|reported))/i;

/** The words of every promise in the text that isn't being denied. */
function promises(text: string, patterns: readonly RegExp[]): string[] {
  return sentences(text).flatMap((s) =>
    patterns.flatMap((p) => {
      const said = [...s.matchAll(new RegExp(p.source, "gi"))];
      return said.filter((m) => !DENIED.test(s.slice(0, m.index))).map((m) => m[0]);
    }),
  );
}

const NUMBER_WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty"];
const NUM = String.raw`(?<![\d.,])\b(\d{1,3}|${NUMBER_WORDS.join("|")})`;
const THINGS = "(?:issues?|findings?|vulnerabilit(?:y|ies)|weakness(?:es)?|problems?)";
const LEVEL = "(critical|high|medium|low)(?:[- ](?:severity|risk|priority))?";
const TOTAL = new RegExp(String.raw`\b(?:found|identified|recorded|confirmed|reported|uncovered|discovered|lists|describes|contains|total of|there (?:are|were))\s+(?:a total of\s+)?${NUM}\s+(?:(?!(?:critical|high|medium|low|of)\b)[a-z]+\s+){0,2}?${THINGS}\b(:[^.]*)?`, "gi");
const BY_LEVEL = new RegExp(String.raw`${NUM}\s+${LEVEL}(?=\s+${THINGS}\b|\s+and\b|\s*[,.;]|\s*$)`, "gi");
const NONE_FOUND = /\bno (?:issues|findings|vulnerabilities) were (?:recorded|found|identified|confirmed)(?=\s*[.,;]|\s*$|\s+(?:on the \d+ systems?|during|in (?:this|the) (?:test|engagement)))/i;
const numberOf = (word: string) => (/^\d/.test(word) ? Number(word) : NUMBER_WORDS.indexOf(word.toLowerCase()));

/** The words of each number in the summary that no reading of the report's own list matches. */
function wrongNumbers(summary: string, included: readonly CheckItem[]): string[] {
  const real = included.filter((i) => i.outcome !== "false_positive");
  const readings = [included, real, included.filter((i) => i.outcome === "confirmed"), real.filter((i) => i.severity !== "info"), real.filter((i) => i.retest_status !== "fixed")];
  const totals = new Set(readings.map((r) => r.length));
  const levels = (severity: string) => readings.map((r) => r.filter((i) => i.severity === severity).length);
  const wrong = [...summary.matchAll(TOTAL)].flatMap((m) => {
    if (!totals.has(numberOf(m[1]))) return [m[0].split(":")[0]];
    const breakdown = [...(m[2] ?? "").matchAll(BY_LEVEL)].find((b) => !levels(b[2].toLowerCase()).includes(numberOf(b[1])));
    return breakdown ? [breakdown[0]] : [];
  });
  // Elsewhere a smaller number may be about some of them ("two high findings let anyone in").
  const tooMany = [...summary.matchAll(BY_LEVEL)].filter((m) => numberOf(m[1]) > Math.max(...levels(m[2].toLowerCase()))).map((m) => m[0]);
  const none = real.length > 0 ? (NONE_FOUND.exec(summary)?.[0] ?? null) : null;
  return [...new Set([...wrong, ...tooMany, ...(none ? [none] : [])])];
}

/** draftReportSummary's sentence, untouched. */
const STARTING_SUMMARY = /^\s*(?:Testing of the \d+ systems? in scope found \d+ issues?: [^.]*|No findings were recorded on the \d+ systems? in scope during the testing window)\.\s*$/;
const LIMITS = /\blimit(?:s|ed|ations?)?\b|\bout of scope\b|\b(?:not|n['’]t)\s+(?:be\s+)?(?:test|cover|includ|look|reach|check)|\bpoint[- ]in[- ]time\b|\bexclud|\bleft out\b|\bonly (?:test|cover|look)|\btesting window\b/i;
const STOPPED = /\bstop|\babort|\bhalt|\bcut short\b|\bended early\b|\bunfinished\b|\bincomplete\b|\bpart[- ]way\b/i;

const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const sameText = (a: string, b: string) => a.replace(/\r\n/g, "\n").trim() === b.replace(/\r\n/g, "\n").trim();
/** The existing rebuild starts again from the findings: it keeps nothing written in the report. */
const REBUILD = "Rebuild the draft to bring the report up to date. That replaces the summary and every change you made to the findings in the report, so copy anything you want to keep first.";
const keyOf = (f: { host: string; check_id: string }) => `${f.host} ${f.check_id}`;
const bandIndex = (severity: string) => (SEVERITIES as readonly string[]).indexOf(severity);

export function checkReport(input: CheckInput): ReportCheck {
  const must_fix: Problem[] = [];
  const worth_a_look: Problem[] = [];
  const add = (must: boolean, rule: CheckRule, to: string, text: string, detail = "") => (must ? must_fix : worth_a_look).push({ rule, to, text, key: `${rule} ${to} ${detail}`.trim() });

  const { state, summary } = input;
  const summaryBox = `report-summary-${input.reportId}`;
  /** Can the findings and the test log still change? */
  const open = canRecordProgress(state);
  const included = input.items.filter((i) => i.included);
  const live = new Map(input.findings.map((f) => [keyOf(f), f]));
  const itemByKey = new Map(input.items.map((i) => [keyOf(i), i]));
  const confirmedFindings = input.findings.filter((f) => f.status === "confirmed");
  /** Would rebuilding bring every confirmed finding in, whole? Not when there are too many, or their evidence is gone. */
  const rebuildable = confirmedFindings.length <= MAX_REPORT_ITEMS && !input.evidenceDeleted;

  const notReady = publishProblem(state, summary);
  if (notReady) add(true, "not_ready", summary.trim() ? REPORT_ANCHORS.report : summaryBox, notReady);
  const areas = coverageProblem(state, input.coverage);
  if (areas) add(true, "test_areas", REPORT_ANCHORS.areas, areas);
  // Checked again here: an area and its tests can be saved at the same moment.
  const tests = checklistProblem(input.coverage.filter((c) => c.status === "done").map((c) => c.area), input.checklist);
  if (tests) add(true, "test_areas", REPORT_ANCHORS.areas, tests);

  if (holdsSecret(summary)) add(true, "secret", summaryBox, "The summary has something that looks like a password, key or token in it. Take it out.");
  if (unfinished(summary)) add(true, "placeholder", summaryBox, "The summary has text left to fill in.");
  const must = promises(summary, [SECURE, SAFE]);
  for (const words of must) add(true, "promise", summaryBox, `The summary says "${words}". No test can show that. Say what was tested and what was found.`, words);
  if (must.length === 0) for (const words of promises(summary, [MAYBE_PROMISE])) add(false, "promise", summaryBox, `The summary says "${words}". Check that it doesn't promise more than a test can show.`, words);

  for (const i of included) {
    const about = `"${i.title}" on ${i.host}`;
    const finding = live.get(keyOf(i));
    const confirmed = i.outcome === "confirmed";
    // The report's copy of a title and severity comes from the finding.
    const fromFinding = open && finding !== undefined;

    for (const [field, name] of FIELDS) {
      const text = i[field] ?? "";
      const to = `${field}-${i.id}`;
      const needed = confirmed && (field === "evidence" ? !input.evidenceDeleted : field !== "analyst_note" && i.severity !== "info");
      // A picture can stand in for words that aren't there, but not for "TBC", which would be printed beside it.
      const shown = field === "evidence" && !text.trim() && (i.pictures ?? 0) > 0;
      if (needed && blank(text) && !shown) add(true, "incomplete", to, `${about} is confirmed, but ${name} is empty.${field === "evidence" && open ? " Write it down, or add a screenshot to the finding." : ""}`);
      // Evidence quotes the customer's own pages, which may say TODO themselves.
      else if (field === "evidence" ? GAP.test(text) : unfinished(text)) add(true, "placeholder", to, `${about} has text left to fill in, under ${name}.`);
      if (holdsSecret(text)) add(true, "secret", to, `${about} has something that looks like a password, key or token in it, under ${name}. Take it out.`);
      if (field !== "evidence") for (const words of promises(text, [SECURE])) add(false, "promise", to, `${about} says "${words}". Check that it doesn't promise more than a test can show.`, words);
    }

    const titleBox = fromFinding ? `${finding.id}-title` : `included-${i.id}`;
    const howToRename = fromFinding ? "Change the title on the finding, then rebuild the draft, which replaces your changes to the report." : "The title can't be changed now, so leave the finding out if it can't go as it is.";
    if (unfinished(i.title)) add(fromFinding, "placeholder", titleBox, `The title of ${about} has text left to fill in. ${howToRename}`);
    // Whatever the state: leaving it out is always possible, and a real password must never go.
    if (holdsSecret(i.title)) add(true, "secret", titleBox, `The title of a finding on ${i.host} has something that looks like a password, key or token in it. ${howToRename}`);

    // The report can't edit these three, so a difference is always an old copy.
    const old = confirmed && finding?.status === "confirmed" ? [...(i.title !== finding.title ? ["title"] : []), ...(i.severity !== finding.severity ? ["severity"] : []), ...((i.cvss_vector ?? null) !== finding.cvss_vector ? ["CVSS score"] : [])] : [];
    for (const what of old) add(rebuildable, "out_of_date", REPORT_ANCHORS.report, `${about}: the finding's ${what} has changed since the report was drafted.${rebuildable ? ` ${REBUILD}` : ""}`, `${i.id} ${what}`);
    // These three can be reworded in the report. If the finding hasn't changed since the
    // first draft that is what happened; otherwise only the analyst can say.
    if (confirmed && finding?.status === "confirmed" && !(input.reportCreatedAt && Date.parse(finding.updated_at) <= Date.parse(input.reportCreatedAt))) {
      for (const [field, name] of FIELDS) {
        if (field === "analyst_note" || (field === "evidence" && input.evidenceDeleted) || sameText(i[field] ?? "", finding[field] ?? "")) continue;
        add(false, "out_of_date", `${field}-${i.id}`, `${about}: the finding was changed after the report was first drafted, and ${name} is different here. Check that the report has the right one.`);
      }
    }

    const scored = i.cvss_vector && !old.includes("severity") && !old.includes("CVSS score") ? scoreCvss(i.cvss_vector) : null;
    if (scored) {
      const steps = Math.abs(bandIndex(i.severity) - bandIndex(scored.rating === "none" ? "info" : scored.rating));
      // One step apart is a judgement a tester may make about this customer. Two is a mistake.
      if (steps > 0) add(fromFinding && steps > 1, "cvss_band", fromFinding ? `${finding.id}-severity` : `included-${i.id}`, `${about} is marked ${i.severity}, but its CVSS score of ${scored.score.toFixed(1)} is ${scored.rating === "none" ? "zero" : scored.rating}.${fromFinding ? " To change either, edit the finding and rebuild the draft, which replaces your changes to the report." : ""}`);
    }

    const listed = input.scope.filter((s) => s.host === i.host.toLowerCase());
    // One taken out part-way was in scope until then, and the report says when.
    if (!listed.some((s) => (s.included || s.taken_out_at) && !s.removed_at)) {
      const ruledOut = listed.some((s) => !s.included && !s.removed_at);
      const wasAgreed = !ruledOut && input.windowStart !== null && listed.some((s) => s.included && s.removed_at && Date.parse(s.removed_at) > Date.parse(input.windowStart!));
      if (wasAgreed) add(false, "out_of_scope", `included-${i.id}`, `${about}: this system was taken out of scope after testing began, so the report no longer lists it.`);
      else add(true, "out_of_scope", `included-${i.id}`, `${about}: this system isn't in the agreed scope. Leave the finding out.`);
    }

    if (confirmed && finding?.status === "withdrawn") add(true, "withdrawn", `outcome-${i.id}`, `${about} was withdrawn, and the customer was told so, but the report still calls it confirmed.`);
    if (confirmed && finding?.status === "ruled_out") add(true, "ruled_out", `outcome-${i.id}`, `${about} was ruled out, but the report still calls it confirmed. Leave it out, or reopen the finding.`);
  }

  const names = (list: readonly { title: string }[]) => `${list.slice(0, 3).map((f) => `"${f.title}"`).join(", ")}${list.length > 3 ? ` and ${list.length - 3} more` : ""}`;
  const missing = confirmedFindings.filter((f) => !itemByKey.has(keyOf(f)));
  if (missing.length > 0) {
    add(rebuildable, "missing_finding", REPORT_ANCHORS.report, `${count(missing.length, "confirmed finding isn't", "confirmed findings aren't")} in the report: ${names(missing)}.${rebuildable ? ` ${REBUILD}` : ""}`);
  }
  const leftOut = confirmedFindings.flatMap((f) => itemByKey.get(keyOf(f)) ?? []).filter((i) => !i.included);
  if (leftOut.length > 0) add(false, "left_out", `included-${leftOut[0].id}`, `${count(leftOut.length, "confirmed finding is", "confirmed findings are")} left out, though the customer has seen ${leftOut.length === 1 ? "it" : "them"}: ${names(leftOut)}.`);

  // A serious result needs an answer the customer or our own record can show: confirmed,
  // withdrawn, ruled out with a reason, or what the report says about it. Leaving it out says nothing.
  const answeredInReport = (i: CheckItem | undefined) => i !== undefined && i.included && (i.outcome !== "not_tested" || state === "aborted");
  const serious = (r: { severity: string; host: string; check_id: string }) => isSerious(r.severity) && !answeredInReport(itemByKey.get(keyOf(r)));
  const seriousDrafts = input.findings.filter((f) => f.status === "draft" && serious(f));
  // Only an agreed system's can be brought in.
  const agreed = (host: string) => input.scope.some((s) => s.host === host.toLowerCase() && (s.included || s.taken_out_at) && !s.removed_at);
  const notBroughtIn = [...new Map([...input.scanned, ...input.items].filter((r) => !live.has(keyOf(r)) && agreed(r.host) && serious(r)).map((r) => [keyOf(r), r])).values()];
  const unanswered = (list: readonly { title: string }[]) => `${count(list.length, "high or critical result has", "high or critical results have")} no answer: ${names(list)}.`;
  if (seriousDrafts.length > 0) {
    const waiting = seriousDrafts.filter((f) => f.rule_out_by).length;
    add(open, "unanswered", REPORT_ANCHORS.findings, `${unanswered(seriousDrafts)}${waiting ? ` ${waiting} ${waiting === 1 ? "is" : "are"} waiting for a second admin to agree.` : ""}${open ? " Confirm each one, or rule it out and say why." : ""}`, "drafts");
  }
  // A full list can't take any more, and a must-fix has to be fixable.
  const room = input.findings.length < MAX_IMPORTED;
  if (notBroughtIn.length > 0) add(open && room, "unanswered", REPORT_ANCHORS.findings, `${unanswered(notBroughtIn)}${open && room ? ' Press "Bring in scan findings", then confirm each one or rule it out.' : ""}`, "scanned");

  // Worth a look only: a lesser draft may be left, and the count the customer reads says so.
  const undecided = (i: CheckItem | undefined) => !i || (i.included && i.outcome === "not_tested");
  const drafts = input.findings.filter((f) => f.status === "draft" && f.severity !== "info" && !seriousDrafts.includes(f) && undecided(itemByKey.get(keyOf(f))));
  if (drafts.length > 0) {
    const levels = SEVERITIES.map((s) => [s, drafts.filter((f) => f.severity === s).length] as const).filter(([, n]) => n > 0);
    add(false, "drafts", REPORT_ANCHORS.findings, `${count(drafts.length, "finding is still a draft", "findings are still drafts")}, neither confirmed nor withdrawn (${levels.map(([s, n]) => `${n} ${s}`).join(", ")}).${open ? " Confirm any that are real." : ""}`);
  }
  const untested = included.filter((i) => i.outcome === "not_tested" && live.get(keyOf(i))?.status !== "draft");
  if (untested.length > 0 && state !== "aborted") add(false, "not_tested", `outcome-${untested[0].id}`, `The report will call ${count(untested.length, "finding")} "Not tested": ${names(untested)}.`);

  for (const c of input.coverage) {
    // Every note goes into the data file, whatever the area's status.
    if (holdsSecret(c.note)) add(true, "secret", REPORT_ANCHORS.areas, `The note on "${c.name}" has something that looks like a password, key or token in it. Take it out.`, c.area);
    if (c.status === "not_applicable" && unfinished(c.note)) add(true, "placeholder", REPORT_ANCHORS.areas, `The reason "${c.name}" doesn't apply has text left to fill in.`, c.area);
  }

  // A stopped engagement may have ended before anything ran.
  if (input.logEntries === 0) add(state === "reported", "empty_log", REPORT_ANCHORS.log, "The test log is empty, so the customer has nothing to check against their own records.");

  // In any state: saying what became of one is never closed.
  const there = input.leftovers.filter((l) => l.status === "there");
  if (there.length > 0) {
    const shown = there.slice(0, 3).map((l) => `"${l.what}" on ${l.host}`).join(", ");
    add(true, "left_behind", REPORT_ANCHORS.leftovers, `${count(there.length, "thing we added is", "things we added are")} still on the customer's systems: ${shown}${there.length > 3 ? ` and ${there.length - 3} more` : ""}. Remove each one, or ask the customer to.`);
  }

  if (summary.trim()) {
    for (const words of wrongNumbers(summary, included)) add(false, "count", summaryBox, `The summary says "${words}", which doesn't match the ${count(included.length, "finding")} in the report.`, words);
    if (STARTING_SUMMARY.test(summary)) add(false, "starting_summary", summaryBox, "The summary is still the sentence it started with. Say what matters most and what to do first.");
    if (state === "aborted" && !STOPPED.test(summary)) add(false, "limits", summaryBox, "Testing was stopped early, and the summary doesn't say so.");
    else if (state !== "aborted" && !LIMITS.test(summary)) add(false, "limits", summaryBox, "The summary doesn't say what the test left out or how it was limited.");
  }
  return { must_fix, worth_a_look };
}

/** The must-fix problems a change would add. Ones already there don't count, so they can't stop a correction. */
export function addedProblems(before: ReportCheck, after: ReportCheck): Problem[] {
  const had = new Set(before.must_fix.map((p) => p.key));
  return after.must_fix.filter((p) => !had.has(p.key));
}

/** One sentence for an answer that refuses. */
export function describeProblems(problems: readonly Problem[]): string {
  const shown = problems.slice(0, 3).map((p) => p.text);
  return `${shown.join(" ")}${problems.length > shown.length ? ` And ${problems.length - shown.length} more.` : ""}`;
}

const ITEM_COLUMNS = "id, host, check_id, severity, title, included, outcome, evidence, business_impact, remediation, analyst_note, cvss_vector, retest_status";

/** Everything the check reads. Any failed read fails the whole. */
export async function loadCheckInput(admin: SupabaseClient, report: { id: string; summary: string; created_at?: string | null }, engagement: Pick<EngagementRow, "id" | "owner" | "state" | "window_start" | "window_end">): Promise<Loaded<CheckInput>> {
  const [items, findings, coverage, checklist, log, scope, handling, shots, scanned, leftovers] = await Promise.all([
    admin.from("engagement_report_items").select(ITEM_COLUMNS).eq("report_id", report.id).order("priority", { ascending: true }),
    loadLiveFindings(admin, engagement.id, "analyst"),
    loadCoverage(admin, engagement.id),
    loadChecklist(admin, engagement.id),
    countEntries(admin, "engagement_activity", engagement.id),
    admin.from("engagement_scope_hosts").select("host, included, removed_at, taken_out_at").eq("engagement_id", engagement.id),
    admin.from("engagements").select("evidence_deleted_at").eq("id", engagement.id).maybeSingle(),
    reportScreenshots(admin, engagement.id),
    loadEngagementFindings(admin, engagement),
    loadLeftovers(admin, engagement.id),
  ]);
  if (!scanned.ok && scanned.error !== NO_WINDOW_ERROR) return { ok: false, error: { message: scanned.error } };
  for (const read of [findings, coverage, checklist, log, shots, leftovers]) if (!read.ok) return read;
  for (const read of [items, scope, handling]) if (read.error) return { ok: false, error: read.error };
  if (!findings.ok || !coverage.ok || !checklist.ok || !log.ok || !shots.ok || !leftovers.ok) return { ok: false, error: { message: "a read failed" } };
  // No rows at all isn't an empty engagement here: the row is the one being published.
  if (!handling.data) return { ok: false, error: { message: "the engagement could not be read" } };
  return {
    ok: true,
    data: {
      state: engagement.state,
      windowStart: engagement.window_start,
      evidenceDeleted: Boolean((handling.data as { evidence_deleted_at: string | null }).evidence_deleted_at),
      reportId: report.id,
      reportCreatedAt: report.created_at ?? null,
      summary: report.summary,
      items: ((items.data ?? []) as CheckItem[]).map((i) => ({ ...i, pictures: shots.data(i.host, i.check_id).filter((s) => !s.deleted_at).length })),
      findings: findings.data,
      coverage: coverage.data,
      checklist: checklist.data,
      logEntries: log.data,
      leftovers: leftovers.data,
      scanned: scanned.ok ? scanned.findings.map((f) => ({ host: f.host, check_id: f.checkId, severity: f.severity, title: f.title })) : [],
      scope: (scope.data ?? []) as CheckInput["scope"],
    },
  };
}
