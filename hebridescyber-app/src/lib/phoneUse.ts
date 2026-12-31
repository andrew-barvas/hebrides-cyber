// How many people use the dashboard on a phone (MB-09), for deciding on a native
// app. Weekly totals only, counted from the sign-ins Supabase already holds
// (count_phone_use() in migration 195): nothing is added to a page or a device.
import type { SupabaseClient } from "@supabase/supabase-js";

export type PhoneWeek = {
  /** The day the count was made, for the seven days before it. */
  countedOn: string;
  people: number;
  onPhone: number;
  /** People whose device we couldn't tell. */
  notKnown: number;
  phoneAlerts: number;
};

/** Three months, and the share that would make a native app worth discussing (MB-10). */
export const WEEKS_TO_DECIDE = 13;
export const SHARE_TO_DECIDE = 30;

/** Pure: a percentage of the people we could tell, or null when that's nobody. */
export function phoneShare(week: PhoneWeek): number | null {
  const known = week.people - week.notKnown;
  return known > 0 ? Math.round((week.onPhone / known) * 100) : null;
}

/** Pure: where the decision stands. Newest first. */
export function phoneSummary(weeks: readonly PhoneWeek[]): string {
  if (weeks.length === 0) return "Not counted yet. The first count is on Monday.";
  if (weeks.length < WEEKS_TO_DECIDE) return `${weeks.length} of ${WEEKS_TO_DECIDE} weeks counted, so it's too early to decide on a native app.`;
  const reached = weeks.filter((w) => (phoneShare(w) ?? 0) >= SHARE_TO_DECIDE).length;
  return `${SHARE_TO_DECIDE}% or more on a phone in ${reached} of the last ${weeks.length} weeks counted. A native app also needs three customers to name something the web app can't do.`;
}

/** Pure: one week in a sentence or two. */
export function phoneText(week: PhoneWeek): string {
  const share = phoneShare(week);
  return `${week.onPhone} of ${week.people} ${week.people === 1 ? "person" : "people"} used it on a phone (${share === null ? "we couldn't tell for anyone" : `${share}% of those we could tell`}). ${week.phoneAlerts} ${week.phoneAlerts === 1 ? "has" : "have"} phone alerts on.`;
}

/** Pure: for the Monday email. Null when this week's count failed. */
export function phoneUseHtml(weeks: readonly PhoneWeek[] | null): string {
  if (weeks === null) return "<p>Phone use couldn't be counted this week.</p>";
  return `<p><strong>On a phone, last seven days:</strong> ${weeks[0] ? `${phoneText(weeks[0])} ` : ""}${phoneSummary(weeks)}</p>`;
}

/** Newest first. Throws when they can't be read: that isn't a week of noughts. */
export async function loadPhoneUse(sb: SupabaseClient): Promise<PhoneWeek[]> {
  const { data, error } = await sb.from("phone_use_weeks").select("counted_on, people, on_phone, not_known, phone_alerts").order("counted_on", { ascending: false }).limit(WEEKS_TO_DECIDE);
  if (error) throw new Error(`Could not read phone use: ${error.message}`);
  return ((data ?? []) as Array<{ counted_on: string; people: number; on_phone: number; not_known: number; phone_alerts: number }>).map((r) => ({
    countedOn: r.counted_on,
    people: r.people,
    onPhone: r.on_phone,
    notKnown: r.not_known,
    phoneAlerts: r.phone_alerts,
  }));
}

/** Makes today's count, replacing one already made today. */
export async function countPhoneUse(sb: SupabaseClient): Promise<void> {
  const { error } = await sb.rpc("count_phone_use");
  if (error) throw new Error(`Could not count phone use: ${error.message}`);
}
