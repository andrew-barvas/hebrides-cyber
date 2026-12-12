// Due dates, reminders, escalation and waivers for training assignments
// (design §6.8). Pure.
//
// Required training has a due date and reminders (for example 3 and 7 days
// in). Once it is overdue it escalates, once, to the rule's named compliance
// contact. Optional training gets its reminders but never escalates. A
// waiver (for example long-term leave) needs a reason and closes the
// assignment.

const DAY_MS = 24 * 60 * 60 * 1000;

export type AssignmentState = {
  assigned_at: string;
  due_at: string | null;
  completed_at: string | null;
  waived_at: string | null;
  required: boolean;
  reminder_count: number;
  escalated_at: string | null;
};

export type RuleTimings = {
  reminder_days: readonly number[];
  escalate_to_email: string | null;
} | null;

export type AssignmentStatus = "completed" | "waived" | "overdue" | "due" | "optional";

export const ASSIGNMENT_STATUS_LABELS: Record<AssignmentStatus, string> = {
  completed: "Completed",
  waived: "Waived",
  overdue: "Past its due date",
  due: "To do",
  optional: "Optional",
};

export function dueDate(assignedAt: Date, dueDays: number | null): Date | null {
  return dueDays ? new Date(assignedAt.getTime() + dueDays * DAY_MS) : null;
}

export function assignmentStatus(a: AssignmentState, now: Date): AssignmentStatus {
  if (a.completed_at) return "completed";
  if (a.waived_at) return "waived";
  if (!a.required) return "optional";
  if (a.due_at && new Date(a.due_at).getTime() < now.getTime()) return "overdue";
  return "due";
}

export type TrainingAction = { type: "remind"; reminderNumber: number } | { type: "escalate"; to: string } | null;

/** The one thing to do for this assignment now, if anything. Run once per assignment per job run. */
export function nextTrainingAction(a: AssignmentState, rule: RuleTimings, now: Date): TrainingAction {
  if (a.completed_at || a.waived_at) return null;
  const status = assignmentStatus(a, now);
  if (status === "overdue") {
    if (!a.escalated_at && rule?.escalate_to_email) return { type: "escalate", to: rule.escalate_to_email };
    return null;
  }
  const days = [...(rule?.reminder_days ?? [])].sort((x, y) => x - y);
  const n = a.reminder_count;
  if (n >= days.length) return null;
  const at = new Date(a.assigned_at).getTime() + days[n] * DAY_MS;
  return now.getTime() >= at ? { type: "remind", reminderNumber: n + 1 } : null;
}

/** Null when the waiver can be recorded, otherwise why not. */
export function waiverProblem(input: { reason: unknown; canWaive: boolean; alreadyClosed: boolean }): string | null {
  if (!input.canWaive) return "Only the account owner or the named compliance contact can waive training.";
  if (input.alreadyClosed) return "This training is already completed or waived.";
  const reason = typeof input.reason === "string" ? input.reason.trim() : "";
  if (reason.length < 5) return "Give a short reason for the waiver, for example long-term leave.";
  if (reason.length > 500) return "Keep the reason under 500 characters.";
  return null;
}

export type CompletionStats = { assigned: number; completed: number; waived: number; overdue: number; open: number; rate: number | null };

/** Completion rate: completed over everything assigned that wasn't waived. Null when nothing applies. */
export function completionStats(rows: readonly AssignmentState[], now: Date): CompletionStats {
  let completed = 0;
  let waived = 0;
  let overdue = 0;
  let open = 0;
  for (const r of rows) {
    const s = assignmentStatus(r, now);
    if (s === "completed") completed++;
    else if (s === "waived") waived++;
    else {
      open++;
      if (s === "overdue") overdue++;
    }
  }
  const counted = rows.length - waived;
  return { assigned: rows.length, completed, waived, overdue, open, rate: counted > 0 ? Math.round((completed / counted) * 100) : null };
}
