// Phishing awareness as evidence (design §6.8): training completion and the
// latest practice campaign, for the security evidence pack and the Lookout
// report. Aggregates only; nobody is named. The loader returns null when
// there's nothing to say, or the tables aren't there yet.
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml } from "../email";
import type { CampaignSummary } from "./results";
import { completionStats, type AssignmentState, type CompletionStats } from "./trainingSchedule";
import { isMissingSchemaError } from "../dbErrors";

const YEAR_MS = 365 * 24 * 60 * 60 * 1000;

export type AwarenessEvidence = {
  since: string;
  training: CompletionStats;
  required: CompletionStats;
  campaigns: number;
  latest: { name: string; finishedOn: string; reportRate: number | null; clickRate: number | null } | null;
};

type CampaignLite = { name: string; completed_at: string | null; window_end: string; summary: Pick<CampaignSummary, "reportRate" | "clickRate"> | null };

/** Pure. Null when there's no training and no finished campaign in the period. */
export function awarenessEvidence(assignments: readonly AssignmentState[], campaigns: readonly CampaignLite[], now: Date): AwarenessEvidence | null {
  if (assignments.length === 0 && campaigns.length === 0) return null;
  const sorted = [...campaigns].sort((a, b) => (b.completed_at ?? b.window_end).localeCompare(a.completed_at ?? a.window_end));
  const last = sorted[0];
  return {
    since: new Date(now.getTime() - YEAR_MS).toISOString().slice(0, 10),
    training: completionStats(assignments, now),
    required: completionStats(assignments.filter((a) => a.required), now),
    campaigns: campaigns.length,
    latest: last ? { name: last.name, finishedOn: (last.completed_at ?? last.window_end).slice(0, 10), reportRate: last.summary?.reportRate ?? null, clickRate: last.summary?.clickRate ?? null } : null,
  };
}

const pct = (v: number | null) => (v === null ? "n/a" : `${v}%`);

/** The insurance-questionnaire answer for "Do staff receive regular security awareness training?". Null when there's nothing to evidence it. */
export function trainingAnswer(e: AwarenessEvidence | null): { source: "evidenced"; answer: string; detail: string[] } | null {
  if (!e || (e.training.assigned === 0 && e.campaigns === 0)) return null;
  const detail: string[] = [];
  if (e.training.assigned > 0) {
    detail.push(`Since ${e.since}: ${e.training.completed} of ${e.training.assigned - e.training.waived} phishing awareness courses completed (${pct(e.training.rate)})${e.training.waived ? `, ${e.training.waived} waived with a recorded reason` : ""}.`);
    if (e.required.assigned > 0) detail.push(`Required training: ${pct(e.required.rate)} completed, ${e.required.overdue} past its due date.`);
  }
  if (e.campaigns > 0) {
    detail.push(`${e.campaigns} practice phishing campaign${e.campaigns === 1 ? "" : "s"} run in Hebrides Cyber.`);
    if (e.latest) detail.push(`Latest, ${e.latest.name} (${e.latest.finishedOn}): ${pct(e.latest.reportRate)} of staff reported it, ${pct(e.latest.clickRate)} opened the link.`);
  }
  return { source: "evidenced", answer: e.training.completed > 0 ? "Yes" : "Yes: practice phishing campaigns", detail };
}

/** An HTML section for a report. Pure; empty when there's nothing to show. */
export function awarenessSectionHtml(e: AwarenessEvidence | null): string {
  const lines = trainingAnswer(e)?.detail ?? [];
  if (!lines.length) return "";
  return `<h2>Staff phishing awareness</h2>
  <ul>${lines.map((l) => `<li>${escapeHtml(l)}</li>`).join("")}</ul>
  <p class="muted">Totals only: individual results stay with the account owner.</p>`;
}

export async function loadAwarenessEvidence(sb: SupabaseClient, owner: string, now: Date = new Date()): Promise<AwarenessEvidence | null> {
  const since = new Date(now.getTime() - YEAR_MS).toISOString();
  const [a, c] = await Promise.all([
    sb.from("training_assignments").select("assigned_at, due_at, completed_at, waived_at, required, reminder_count, escalated_at").eq("owner", owner).gte("assigned_at", since).limit(5000),
    sb.from("phishing_campaigns").select("name, completed_at, window_end, summary").eq("owner", owner).eq("status", "done").gte("window_end", since).limit(200),
  ]);
  // Thrown, not null: null means there is nothing to show. Callers decide whether they can do without it.
  const failed = [a.error, c.error].find((e) => e && !isMissingSchemaError(e));
  if (failed) throw new Error(failed.message);
  if (a.error || c.error) return null; // the tables aren't there yet
  return awarenessEvidence((a.data ?? []) as AssignmentState[], (c.data ?? []) as CampaignLite[], now);
}
