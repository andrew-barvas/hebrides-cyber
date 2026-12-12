import { describe, expect, it } from "vitest";
import { clientCourse, COURSES, courseById, scoreQuiz } from "./courses";
import { DEFAULT_RULES, evaluateTrainingRules, ruleProblems, TRAINING_RESEARCH_NOTE, TRIGGER_LABELS, type RecipientOutcome, type RuleDraft, type TrainingRule } from "./trainingRules";
import { assignmentStatus, completionStats, dueDate, nextTrainingAction, waiverProblem, type AssignmentState } from "./trainingSchedule";

const NOW = new Date("2026-12-12T12:00:00Z");
const DAY = 24 * 60 * 60 * 1000;

const rule = (over: Partial<TrainingRule> = {}): TrainingRule => ({
  id: "r1",
  trigger: "clicked",
  course_id: "practice-email-refresher",
  required: false,
  due_days: null,
  reminder_days: [],
  skip_if_reported: true,
  escalate_to_name: null,
  escalate_to_email: null,
  enabled: true,
  ...over,
});
const out = (email: string, over: Partial<RecipientOutcome> = {}): RecipientOutcome => ({ email, clicked: false, submitted: false, reported: false, ...over });

const outcomes = [
  out("clicker@acme.test", { clicked: true, name: "Clicker" }),
  out("submitter@acme.test", { submitted: true }),
  out("reporter@acme.test", { clicked: true, reported: true }),
  out("careful@acme.test"),
  out("not-an-email"),
];

const evaluate = (rules: TrainingRule[], extra: Partial<Parameters<typeof evaluateTrainingRules>[0]> = {}) =>
  evaluateTrainingRules({ rules, outcomes, clickedPreviously: new Set(), existing: [], now: NOW, ...extra });

describe("evaluateTrainingRules", () => {
  it("everyone: every valid recipient, reporters included", () => {
    expect(evaluate([rule({ trigger: "everyone" })]).map((p) => p.email)).toEqual(["clicker@acme.test", "submitter@acme.test", "reporter@acme.test", "careful@acme.test"]);
  });

  it("clicked: clicks and submissions, skipping anyone who reported", () => {
    const p = evaluate([rule()]);
    expect(p.map((x) => x.email)).toEqual(["clicker@acme.test", "submitter@acme.test"]);
    expect(p[0]).toMatchObject({ name: "Clicker", ruleId: "r1", required: false, dueAt: null });
  });

  it("can include reporters when the rule says so", () => {
    expect(evaluate([rule({ skip_if_reported: false })]).map((x) => x.email)).toContain("reporter@acme.test");
  });

  it("submitted: only the form submissions", () => {
    expect(evaluate([rule({ trigger: "submitted" })]).map((x) => x.email)).toEqual(["submitter@acme.test"]);
  });

  it("repeat: clicked here and in their previous campaign", () => {
    const p = evaluate([rule({ trigger: "repeat" })], { clickedPreviously: new Set(["clicker@acme.test", "careful@acme.test"]) });
    expect(p.map((x) => x.email)).toEqual(["clicker@acme.test"]);
  });

  it("sets a due date on required training", () => {
    const p = evaluate([rule({ required: true, due_days: 14 })]);
    expect(p[0].dueAt?.toISOString()).toBe(new Date(NOW.getTime() + 14 * DAY).toISOString());
  });

  it("skips disabled rules, unknown courses and anyone with an open assignment", () => {
    expect(evaluate([rule({ enabled: false })])).toEqual([]);
    expect(evaluate([rule({ course_id: "nope" })])).toEqual([]);
    const existing = [{ recipient_email: "Clicker@acme.test", course_id: "practice-email-refresher", completed_at: null, waived_at: null }];
    expect(evaluate([rule()], { existing }).map((x) => x.email)).toEqual(["submitter@acme.test"]);
  });

  it("treats everyone as yearly: skips a course completed in the last year, not one completed earlier", () => {
    const existing = [
      { recipient_email: "careful@acme.test", course_id: "spotting-phishing", completed_at: new Date(NOW.getTime() - 100 * DAY).toISOString(), waived_at: null },
      { recipient_email: "clicker@acme.test", course_id: "spotting-phishing", completed_at: new Date(NOW.getTime() - 400 * DAY).toISOString(), waived_at: null },
    ];
    const p = evaluate([rule({ trigger: "everyone", course_id: "spotting-phishing" })], { existing });
    expect(p.map((x) => x.email)).not.toContain("careful@acme.test");
    expect(p.map((x) => x.email)).toContain("clicker@acme.test");
  });

  it("merges two rules for the same course: required wins, with the earlier due date", () => {
    const p = evaluate([
      rule({ id: "a" }),
      rule({ id: "b", trigger: "submitted", required: true, due_days: 14 }),
      rule({ id: "c", trigger: "submitted", required: true, due_days: 7 }),
      rule({ id: "d", trigger: "submitted", required: true, due_days: 30 }),
    ]);
    const s = p.find((x) => x.email === "submitter@acme.test");
    expect(s).toMatchObject({ ruleId: "c", required: true });
    expect(s?.dueAt?.getTime()).toBe(NOW.getTime() + 7 * DAY);
    expect(p.find((x) => x.email === "clicker@acme.test")).toMatchObject({ ruleId: "a", required: false });
  });
});

describe("ruleProblems", () => {
  const base: RuleDraft = { trigger: "clicked", course_id: "practice-email-refresher", required: false, due_days: null, reminder_days: [], escalate_to_name: null, escalate_to_email: null };

  it("accepts a sensible rule", () => {
    expect(ruleProblems(base)).toEqual([]);
    expect(ruleProblems({ ...base, required: true, due_days: 14, reminder_days: [3, 7], escalate_to_name: "Pat", escalate_to_email: "pat@acme.test" })).toEqual([]);
  });

  it("explains what's wrong", () => {
    const all = (r: Partial<RuleDraft>) => ruleProblems({ ...base, ...r }).join(" ");
    expect(all({ trigger: "nope" })).toMatch(/starts this rule/);
    expect(all({ course_id: "nope" })).toMatch(/course/);
    expect(all({ required: true })).toMatch(/needs a due date/);
    expect(all({ required: true, due_days: 14 })).toMatch(/compliance contact/);
    expect(all({ due_days: 0 })).toMatch(/between 1 and 365/);
    expect(all({ due_days: 10, reminder_days: [3, 10] })).toMatch(/before the due date/);
    expect(all({ reminder_days: [3, 3] })).toMatch(/only appear once/);
    expect(all({ reminder_days: [0] })).toMatch(/between 1 and 365 days after/);
    expect(all({ reminder_days: [1, 2, 3, 4, 5, 6] })).toMatch(/five reminders/);
    expect(all({ escalate_to_email: "bad" })).toMatch(/isn't valid/);
  });

  it("ships the recommended defaults, the research note and labels", () => {
    expect(DEFAULT_RULES.map((r) => r.trigger)).toEqual(["everyone", "clicked"]);
    expect(DEFAULT_RULES.every((r) => !r.required)).toBe(true);
    expect(TRAINING_RESEARCH_NOTE).toMatch(/ETH Zurich/);
    expect(Object.keys(TRIGGER_LABELS)).toEqual(["everyone", "clicked", "submitted", "repeat"]);
  });
});

describe("training schedule", () => {
  const a = (over: Partial<AssignmentState> = {}): AssignmentState => ({
    assigned_at: new Date(NOW.getTime() - 4 * DAY).toISOString(),
    due_at: new Date(NOW.getTime() + 10 * DAY).toISOString(),
    completed_at: null,
    waived_at: null,
    required: true,
    reminder_count: 0,
    escalated_at: null,
    ...over,
  });
  const timings = { reminder_days: [7, 3], escalate_to_email: "pat@acme.test" };

  it("works out due dates and statuses", () => {
    expect(dueDate(NOW, 14)?.getTime()).toBe(NOW.getTime() + 14 * DAY);
    expect(dueDate(NOW, null)).toBeNull();
    expect(assignmentStatus(a(), NOW)).toBe("due");
    expect(assignmentStatus(a({ due_at: new Date(NOW.getTime() - DAY).toISOString() }), NOW)).toBe("overdue");
    expect(assignmentStatus(a({ required: false }), NOW)).toBe("optional");
    expect(assignmentStatus(a({ completed_at: NOW.toISOString() }), NOW)).toBe("completed");
    expect(assignmentStatus(a({ waived_at: NOW.toISOString() }), NOW)).toBe("waived");
  });

  it("sends reminders in order, one at a time", () => {
    expect(nextTrainingAction(a(), timings, NOW)).toEqual({ type: "remind", reminderNumber: 1 });
    expect(nextTrainingAction(a({ reminder_count: 1 }), timings, NOW)).toBeNull();
    expect(nextTrainingAction(a({ reminder_count: 1, assigned_at: new Date(NOW.getTime() - 8 * DAY).toISOString() }), timings, NOW)).toEqual({ type: "remind", reminderNumber: 2 });
    expect(nextTrainingAction(a({ reminder_count: 2, assigned_at: new Date(NOW.getTime() - 8 * DAY).toISOString() }), timings, NOW)).toBeNull();
    expect(nextTrainingAction(a({ assigned_at: NOW.toISOString() }), timings, NOW)).toBeNull();
    expect(nextTrainingAction(a(), null, NOW)).toBeNull();
  });

  it("escalates overdue required training once, to the named contact", () => {
    const overdue = a({ due_at: new Date(NOW.getTime() - DAY).toISOString() });
    expect(nextTrainingAction(overdue, timings, NOW)).toEqual({ type: "escalate", to: "pat@acme.test" });
    expect(nextTrainingAction({ ...overdue, escalated_at: NOW.toISOString() }, timings, NOW)).toBeNull();
    expect(nextTrainingAction(overdue, { ...timings, escalate_to_email: null }, NOW)).toBeNull();
  });

  it("does nothing for closed assignments, and never escalates optional training", () => {
    expect(nextTrainingAction(a({ completed_at: NOW.toISOString() }), timings, NOW)).toBeNull();
    expect(nextTrainingAction(a({ waived_at: NOW.toISOString() }), timings, NOW)).toBeNull();
    const optional = a({ required: false, due_at: null, assigned_at: new Date(NOW.getTime() - 30 * DAY).toISOString(), reminder_count: 2 });
    expect(nextTrainingAction(optional, timings, NOW)).toBeNull();
  });

  it("checks waivers", () => {
    expect(waiverProblem({ reason: "Long-term leave", canWaive: true, alreadyClosed: false })).toBeNull();
    expect(waiverProblem({ reason: "Long-term leave", canWaive: false, alreadyClosed: false })).toMatch(/owner or the named compliance contact/);
    expect(waiverProblem({ reason: "Long-term leave", canWaive: true, alreadyClosed: true })).toMatch(/already/);
    expect(waiverProblem({ reason: "no", canWaive: true, alreadyClosed: false })).toMatch(/reason/);
    expect(waiverProblem({ reason: 5, canWaive: true, alreadyClosed: false })).toMatch(/reason/);
    expect(waiverProblem({ reason: "x".repeat(501), canWaive: true, alreadyClosed: false })).toMatch(/500/);
  });

  it("works out completion rates, leaving waivers out", () => {
    const s = completionStats(
      [a({ completed_at: NOW.toISOString() }), a({ waived_at: NOW.toISOString() }), a({ due_at: new Date(NOW.getTime() - DAY).toISOString() }), a()],
      NOW,
    );
    expect(s).toEqual({ assigned: 4, completed: 1, waived: 1, overdue: 1, open: 2, rate: 33 });
    expect(completionStats([], NOW).rate).toBeNull();
  });
});

describe("courses", () => {
  it("have unique ids, content, and answers inside their options", () => {
    expect(new Set(COURSES.map((c) => c.id)).size).toBe(COURSES.length);
    for (const c of COURSES) {
      expect(c.sections.length).toBeGreaterThan(0);
      for (const q of c.quiz) expect(q.answer).toBeLessThan(q.options.length);
      expect(JSON.stringify(c)).not.toMatch(/you failed/i);
    }
  });

  it("never sends the answers to the browser", () => {
    const c = clientCourse(COURSES[0]);
    expect(JSON.stringify(c)).not.toMatch(/"answer"|explain/);
  });

  it("scores quizzes", () => {
    const c = courseById("practice-email-refresher");
    expect(c).not.toBeNull();
    if (!c) return;
    expect(scoreQuiz(c, [1, 0])).toMatchObject({ score: 100, passed: true });
    expect(scoreQuiz(c, [1, 2])).toMatchObject({ score: 50, passed: true });
    expect(scoreQuiz(c, [])).toMatchObject({ score: 0, passed: false });
    expect(scoreQuiz({ ...c, quiz: [] }, []).score).toBe(100);
    expect(courseById(null)).toBeNull();
  });
});
