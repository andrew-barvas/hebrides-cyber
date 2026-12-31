// How many people run a free check, sign up, prove a site and start paying
// each week (CM-10). Totals only: no names, addresses or websites. The counting
// is weekly_funnel() in migration 155; this asks for whole weeks, Monday to
// Sunday in UTC, for the Monday email to us and the admin Overview.
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml } from "./email";
import { FUNNEL_STEPS, countText, dayText, type FunnelWeek } from "./weeklyFunnelText";

const DAY_MS = 86_400_000;
const WEEK_MS = 7 * DAY_MS;

/** Pure: the start of the week `now` is in, Monday 00:00 UTC. */
export function weekStart(now: Date): Date {
  const midnight = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  return new Date(midnight - ((now.getUTCDay() + 6) % 7) * DAY_MS);
}

type Row = { free_checks: number | null; sign_ups: number; first_proofs: number; first_payments: number };

/** The last finished week, then the one before. Throws if either can't be read: that isn't a week of noughts. */
export async function loadWeeklyFunnel(sb: SupabaseClient, now: Date = new Date()): Promise<[FunnelWeek, FunnelWeek]> {
  const thisWeek = weekStart(now).getTime();
  const read = async (from: number): Promise<FunnelWeek> => {
    const start = new Date(from);
    const { data, error } = await sb.rpc("weekly_funnel", { p_from: start.toISOString(), p_to: new Date(from + WEEK_MS).toISOString() });
    const row = (data as Row[] | null)?.[0];
    if (error || !row) throw new Error(`Could not count the week: ${error?.message ?? "no answer"}`);
    return { from: start.toISOString().slice(0, 10), freeChecks: row.free_checks, signUps: row.sign_ups, firstProofs: row.first_proofs, firstPayments: row.first_payments };
  };
  return Promise.all([read(thisWeek - WEEK_MS), read(thisWeek - 2 * WEEK_MS)]);
}

/** Pure: the Monday email to us. Always sent, so a quiet week can't be mistaken for a broken job. */
export function funnelEmail([last, before]: [FunnelWeek, FunnelWeek], adminUrl: string, extraHtml = ""): { subject: string; html: string } {
  const cell = "padding:6px 16px 6px 0;text-align:left;";
  return {
    subject: `Week of ${dayText(last.from)}: ${countText(last.signUps)} sign-up${last.signUps === 1 ? "" : "s"}, ${countText(last.firstPayments)} started paying`,
    html: [
      `<p>Monday ${dayText(last.from)} to Sunday, compared with the week before.</p>`,
      `<table style="border-collapse:collapse;"><tr><th style="${cell}"></th><th style="${cell}">Last week</th><th style="${cell}">Week before</th></tr>`,
      ...FUNNEL_STEPS.map((s) => `<tr><td style="${cell}">${s.label}</td><td style="${cell}"><strong>${countText(last[s.key])}</strong></td><td style="${cell}">${countText(before[s.key])}</td></tr>`),
      "</table>",
      "<p>Different people can be at each step in the same week, so don't read these as a conversion rate. Our own admin accounts aren't counted.</p>",
      extraHtml,
      `<p><a href="${escapeHtml(adminUrl)}">Open the admin panel</a></p>`,
    ].join(""),
  };
}

/** Adds one to today's free checks. Best effort: it must never fail the check. */
export async function countFreeCheck(sb: SupabaseClient): Promise<void> {
  try {
    const { error } = await sb.rpc("count_free_check");
    if (error) console.error("[instant-check] could not count the check:", error.message);
  } catch {
    console.error("[instant-check] could not count the check");
  }
}
