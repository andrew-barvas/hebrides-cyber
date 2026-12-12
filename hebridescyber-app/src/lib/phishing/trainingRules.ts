// Training rules (design §6.8, ⚑ D5). Pure.
//
// A rule names a trigger, a course, whether it is required, and the timings.
// evaluateTrainingRules turns one finished campaign's outcomes into the
// assignments to create:
//   everyone   every recipient (skipped for anyone who completed the same
//              course in the last year, so it works as a yearly baseline)
//   clicked    anyone who clicked (submitting the form counts as a click)
//   submitted  anyone who submitted the landing form
//   repeat     anyone who clicked in this campaign and in their previous one
// A rule can skip anyone who reported the email, since reporting is the
// behaviour we want. Nobody gets two open assignments for the same course.
import { courseById } from "./courses";
import { normaliseEmail } from "./sender";

export const TRIGGERS = ["everyone", "clicked", "submitted", "repeat"] as const;
export type Trigger = (typeof TRIGGERS)[number];

export const TRIGGER_LABELS: Record<Trigger, string> = {
  everyone: "Everyone (once a year, or after each campaign for anyone not done this year)",
  clicked: "Clicked the link",
  submitted: "Submitted the landing form",
  repeat: "Clicked in two campaigns in a row",
};

/** Shown beside the rule options, so the customer chooses with the evidence in front of them (§6.8). */
export const TRAINING_RESEARCH_NOTE =
  "Research points one way: blame makes things worse. A large study at ETH Zurich (Lain, Kostiainen and Čapkun, 2022) found that training shown straight after a failed simulation didn't make people more resilient and may have made some more likely to click, while encouraging reporting worked well. The NCSC also advises against blaming people who click. We recommend a course for everyone, optional follow-up after a click, and skipping anyone who reported. Required training is your decision as the employer; if you use it, keep the wording supportive.";

export const YEAR_MS = 365 * 24 * 60 * 60 * 1000;
const DAY_MS = 24 * 60 * 60 * 1000;

export type TrainingRule = {
  id: string;
  trigger: Trigger;
  course_id: string;
  required: boolean;
  due_days: number | null;
  reminder_days: number[];
  skip_if_reported: boolean;
  escalate_to_name: string | null;
  escalate_to_email: string | null;
  enabled: boolean;
};

export type RecipientOutcome = {
  email: string;
  name?: string | null;
  clicked: boolean;
  submitted: boolean;
  reported: boolean;
};

export type ExistingAssignment = {
  recipient_email: string;
  course_id: string;
  completed_at: string | null;
  waived_at: string | null;
};

export type PlannedAssignment = {
  email: string;
  name: string | null;
  courseId: string;
  ruleId: string;
  required: boolean;
  dueAt: Date | null;
};

function matches(rule: TrainingRule, o: RecipientOutcome, previousClicked: boolean): boolean {
  if (rule.trigger !== "everyone" && rule.skip_if_reported && o.reported) return false;
  const clicked = o.clicked || o.submitted;
  switch (rule.trigger) {
    case "everyone":
      return true;
    case "clicked":
      return clicked;
    case "submitted":
      return o.submitted;
    case "repeat":
      return clicked && previousClicked;
  }
}

export function evaluateTrainingRules(input: {
  rules: readonly TrainingRule[];
  outcomes: readonly RecipientOutcome[];
  /** Lowercased emails of recipients who clicked in their previous campaign (for "repeat"). */
  clickedPreviously: ReadonlySet<string>;
  existing: readonly ExistingAssignment[];
  now: Date;
}): PlannedAssignment[] {
  const now = input.now.getTime();
  const openKey = new Set<string>();
  const recentlyCompleted = new Set<string>();
  for (const a of input.existing) {
    const key = `${a.recipient_email.toLowerCase()}|${a.course_id}`;
    if (!a.completed_at && !a.waived_at) openKey.add(key);
    if (a.completed_at && now - new Date(a.completed_at).getTime() < YEAR_MS) recentlyCompleted.add(key);
  }

  const planned = new Map<string, PlannedAssignment>();
  for (const rule of input.rules) {
    if (!rule.enabled || !courseById(rule.course_id)) continue;
    for (const o of input.outcomes) {
      const email = normaliseEmail(o.email);
      if (!email) continue;
      if (!matches(rule, o, input.clickedPreviously.has(email))) continue;
      const key = `${email}|${rule.course_id}`;
      if (openKey.has(key)) continue;
      if (rule.trigger === "everyone" && recentlyCompleted.has(key)) continue;
      const dueAt = rule.required && rule.due_days ? new Date(now + rule.due_days * DAY_MS) : null;
      const prev = planned.get(key);
      if (!prev) {
        planned.set(key, { email, name: o.name?.trim() || null, courseId: rule.course_id, ruleId: rule.id, required: rule.required, dueAt });
        continue;
      }
      // Two rules for the same course: required wins, and the earlier due date.
      if (rule.required && (!prev.required || (dueAt && prev.dueAt && dueAt < prev.dueAt))) {
        planned.set(key, { ...prev, ruleId: rule.id, required: true, dueAt });
      }
    }
  }
  return [...planned.values()];
}

export type RuleDraft = {
  trigger: string;
  course_id: string;
  required: boolean;
  due_days: number | null;
  reminder_days: number[];
  escalate_to_name: string | null;
  escalate_to_email: string | null;
};

/** Problems with a rule, as messages for the settings page; empty when it's fine. */
export function ruleProblems(r: RuleDraft): string[] {
  const out: string[] = [];
  if (!(TRIGGERS as readonly string[]).includes(r.trigger)) out.push("Choose what starts this rule.");
  if (!courseById(r.course_id)) out.push("Choose a course.");
  if (r.due_days !== null && (!Number.isInteger(r.due_days) || r.due_days < 1 || r.due_days > 365)) out.push("The due date must be between 1 and 365 days.");
  if (r.required && r.due_days === null) out.push("Required training needs a due date.");
  if (r.reminder_days.length > 5) out.push("Use five reminders or fewer.");
  const sorted = [...r.reminder_days].sort((a, b) => a - b);
  if (r.reminder_days.some((d) => !Number.isInteger(d) || d < 1 || d > 365)) out.push("Reminders must be between 1 and 365 days after assigning.");
  if (new Set(sorted).size !== sorted.length) out.push("Each reminder day can only appear once.");
  if (r.due_days !== null && sorted.some((d) => d >= (r.due_days as number))) out.push("Reminders must come before the due date.");
  if (r.required) {
    if (!r.escalate_to_name?.trim() || !normaliseEmail(r.escalate_to_email)) {
      out.push("Required training needs a named compliance contact, who is told when someone's training is overdue.");
    }
  } else if (r.escalate_to_email && !normaliseEmail(r.escalate_to_email)) {
    out.push("The compliance contact's email address isn't valid.");
  }
  return out;
}

/** The rules every customer starts with (design ⚑ D5): a course for everyone, optional follow-up after a click. */
export const DEFAULT_RULES: ReadonlyArray<Omit<TrainingRule, "id">> = [
  { trigger: "everyone", course_id: "spotting-phishing", required: false, due_days: null, reminder_days: [], skip_if_reported: true, escalate_to_name: null, escalate_to_email: null, enabled: true },
  { trigger: "clicked", course_id: "practice-email-refresher", required: false, due_days: null, reminder_days: [], skip_if_reported: true, escalate_to_name: null, escalate_to_email: null, enabled: true },
];
