// Training rules, waivers and course completion (migration 089, design §6.8).
// Server only. The rules are the account owner's; waivers are the owner's or
// the named compliance contact's, always with a reason; completion comes
// from the person's own course link.
import type { SupabaseClient } from "@supabase/supabase-js";
import { courseById, scoreQuiz, type QuizResult } from "./courses";
import { normaliseEmail } from "./sender";
import type { StoreResult } from "./templateStore";
import { ruleProblems, type RuleDraft, type TrainingRule } from "./trainingRules";
import { waiverProblem } from "./trainingSchedule";
import { ASSIGNMENT_COLUMNS, type AssignmentRow } from "./trainingStore";

const fail = <T>(status: number, error: string): StoreResult<T> => ({ ok: false, status, error });

export const RULE_COLUMNS = "id, owner, trigger, course_id, required, due_days, reminder_days, skip_if_reported, escalate_to_name, escalate_to_email, enabled, created_at, updated_at";
export const MAX_RULES = 20;

export type RuleInput = RuleDraft & { skip_if_reported: boolean; enabled: boolean };

/** The columns a rule is stored with, tidied. Pure. */
export function ruleColumns(r: RuleInput) {
  return {
    trigger: r.trigger,
    course_id: r.course_id,
    required: r.required,
    due_days: r.due_days,
    reminder_days: [...new Set(r.reminder_days)].sort((a, b) => a - b),
    skip_if_reported: r.skip_if_reported,
    escalate_to_name: r.escalate_to_name?.trim() || null,
    escalate_to_email: normaliseEmail(r.escalate_to_email),
    enabled: r.enabled,
  };
}

export async function listRules(sb: SupabaseClient, owner: string): Promise<TrainingRule[]> {
  const { data, error } = await sb.from("training_rules").select(RULE_COLUMNS).eq("owner", owner).order("created_at", { ascending: true });
  if (error) throw error;
  return (data ?? []) as TrainingRule[];
}

export async function createRule(sb: SupabaseClient, owner: string, input: RuleInput, actorId: string): Promise<StoreResult<TrainingRule>> {
  const problems = ruleProblems(input);
  if (problems.length) return fail(400, problems.join(" "));
  const { count } = await sb.from("training_rules").select("id", { count: "exact", head: true }).eq("owner", owner);
  if ((count ?? 0) >= MAX_RULES) return fail(400, `Keep to ${MAX_RULES} rules or fewer.`);
  const { data, error } = await sb.from("training_rules").insert({ ...ruleColumns(input), owner, created_by: actorId }).select(RULE_COLUMNS).single();
  if (error || !data) return fail(500, error?.message ?? "Could not save the rule.");
  return { ok: true, value: data as TrainingRule };
}

export async function updateRule(sb: SupabaseClient, owner: string, id: string, input: RuleInput, now: Date = new Date()): Promise<StoreResult<TrainingRule>> {
  const problems = ruleProblems(input);
  if (problems.length) return fail(400, problems.join(" "));
  const { data, error } = await sb.from("training_rules").update({ ...ruleColumns(input), updated_at: now.toISOString() }).eq("id", id).eq("owner", owner).select(RULE_COLUMNS).maybeSingle();
  if (error) return fail(500, error.message);
  if (!data) return fail(404, "Rule not found.");
  return { ok: true, value: data as TrainingRule };
}

export async function deleteRule(sb: SupabaseClient, owner: string, id: string): Promise<StoreResult<{ id: string }>> {
  const { data, error } = await sb.from("training_rules").delete().eq("id", id).eq("owner", owner).select("id").maybeSingle();
  if (error) return fail(500, error.message);
  if (!data) return fail(404, "Rule not found.");
  return { ok: true, value: { id } };
}

export async function listAssignments(sb: SupabaseClient, owner: string): Promise<AssignmentRow[]> {
  const { data, error } = await sb.from("training_assignments").select(ASSIGNMENT_COLUMNS).eq("owner", owner).order("assigned_at", { ascending: false }).limit(5000);
  if (error) throw error;
  return (data ?? []) as AssignmentRow[];
}

export async function waiveAssignment(
  sb: SupabaseClient,
  owner: string,
  id: string,
  input: { reason: unknown; actorId: string; canWaive: boolean },
  now: Date = new Date(),
): Promise<StoreResult<AssignmentRow>> {
  const { data: found, error: fErr } = await sb.from("training_assignments").select(ASSIGNMENT_COLUMNS).eq("id", id).eq("owner", owner).maybeSingle();
  if (fErr) return fail(500, fErr.message);
  const a = found as AssignmentRow | null;
  if (!a) return fail(404, "Assignment not found.");
  const problem = waiverProblem({ reason: input.reason, canWaive: input.canWaive, alreadyClosed: Boolean(a.completed_at || a.waived_at) });
  if (problem) return fail(input.canWaive ? 409 : 403, problem);
  const { data, error } = await sb
    .from("training_assignments")
    .update({ waived_by: input.actorId, waived_at: now.toISOString(), waived_reason: String(input.reason).trim() })
    .eq("id", id)
    .is("completed_at", null)
    .is("waived_at", null)
    .select(ASSIGNMENT_COLUMNS)
    .maybeSingle();
  if (error) return fail(500, error.message);
  if (!data) return fail(409, "This training was completed or waived meanwhile.");
  return { ok: true, value: data as AssignmentRow };
}

/**
 * Marks the course done when the quiz is passed. Not passing is fine: the
 * person sees the explanations and can try again.
 */
export async function completeAssignment(sb: SupabaseClient, a: AssignmentRow, answers: readonly unknown[], now: Date = new Date()): Promise<StoreResult<QuizResult & { completed: boolean; alreadyDone: boolean }>> {
  const course = courseById(a.course_id);
  if (!course) return fail(404, "This course is no longer available.");
  const result = scoreQuiz(course, answers);
  if (a.completed_at || a.waived_at) return { ok: true, value: { ...result, completed: Boolean(a.completed_at), alreadyDone: true } };
  if (!result.passed) return { ok: true, value: { ...result, completed: false, alreadyDone: false } };
  const { error } = await sb.from("training_assignments").update({ completed_at: now.toISOString(), score: result.score }).eq("id", a.id).is("completed_at", null);
  if (error) return fail(500, error.message);
  return { ok: true, value: { ...result, completed: true, alreadyDone: false } };
}
