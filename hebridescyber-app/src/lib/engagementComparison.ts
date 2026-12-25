// What changed between a penetration test and the one it repeats (migration 141).
//
// Both sides come from the published reports, so it only ever says what the
// customer has already been shown. "Fixed" is only said of a finding a retest
// showed to be fixed: one that wasn't found this time is called that, and one
// nobody could look for again says so.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import type { Loaded } from "./engagementProgress";
import type { ComparedFinding, Comparison } from "./engagementComparisonText";
import { SEVERITIES, type FindingSeverity } from "./findingsView";

type Item = { report_id: string; host: string; check_id: string; title: string; severity: FindingSeverity; outcome: string; retest_status: string };

const keyOf = (i: Item) => `${i.host} ${i.check_id}`;
const byWorst = (a: ComparedFinding, b: ComparedFinding) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.title.localeCompare(b.title);

export function compareItems(before: readonly Item[], now: readonly Item[], hostsBefore: ReadonlySet<string>, hostsNow: ReadonlySet<string>): Omit<Comparison, "previous"> {
  const show = (i: Item, note: ComparedFinding["note"]): ComparedFinding => ({ host: i.host, title: i.title, severity: i.severity, note });
  const confirmed = (items: readonly Item[]) => new Map(items.filter((i) => i.outcome === "confirmed").map((i) => [keyOf(i), i]));
  const was = confirmed(before);
  const is = confirmed(now);
  const untested = new Set(now.filter((i) => i.outcome === "not_tested").map(keyOf));
  const still = [...is].filter(([k]) => was.has(k)).map(([k, i]) => show(i, was.get(k)!.retest_status === "fixed" ? "came_back" : "none"));
  const fresh = [...is].filter(([k]) => !was.has(k)).map(([, i]) => show(i, hostsBefore.has(i.host) ? "none" : "new_system"));
  const gone = [...was]
    .filter(([k]) => !is.has(k))
    .map(([k, i]) => show(i, i.retest_status === "fixed" ? "fixed" : !hostsNow.has(i.host) ? "not_in_scope" : untested.has(k) ? "not_tested" : "not_found"));
  return { still: still.sort(byWorst), new: fresh.sort(byWorst), gone: gone.sort(byWorst) };
}

/** Null when this engagement repeats none, or either report isn't published. */
export async function loadComparison(admin: SupabaseClient, e: { id: string; owner: string }): Promise<Loaded<Comparison | null>> {
  const nothing = { ok: true, data: null } as const;
  const link = await admin.from("engagements").select("previous_engagement_id").eq("id", e.id).maybeSingle();
  if (link.error) return isMissingSchemaError(link.error) ? nothing : { ok: false, error: link.error };
  const previousId = (link.data as { previous_engagement_id: string | null } | null)?.previous_engagement_id;
  if (!previousId) return nothing;
  // The same account only, whatever the link says.
  const previous = await admin.from("engagements").select("id, reference").eq("id", previousId).eq("owner", e.owner).maybeSingle();
  if (previous.error) return { ok: false, error: previous.error };
  if (!previous.data) return nothing;

  const ids = [previousId, e.id];
  const [reports, scope] = await Promise.all([
    admin.from("engagement_reports").select("id, engagement_id, status").in("engagement_id", ids),
    admin.from("engagement_scope_hosts").select("engagement_id, host").in("engagement_id", ids).eq("included", true).is("removed_at", null),
  ]);
  const failed = reports.error ?? scope.error;
  if (failed) return { ok: false, error: failed };
  const shown = ((reports.data ?? []) as Array<{ id: string; engagement_id: string; status: string }>).filter((r) => r.status !== "draft");
  const reportOf = (id: string) => shown.find((r) => r.engagement_id === id)?.id;
  const [before, now] = [reportOf(previousId), reportOf(e.id)];
  if (!before || !now) return nothing;

  const hosts = (id: string) => new Set(((scope.data ?? []) as Array<{ engagement_id: string; host: string }>).filter((s) => s.engagement_id === id).map((s) => s.host));
  // At most 200 items a report (MAX_REPORT_ITEMS).
  const items = await admin.from("engagement_report_items").select("report_id, host, check_id, title, severity, outcome, retest_status").in("report_id", [before, now]).eq("included", true).limit(1000);
  if (items.error) return { ok: false, error: items.error };
  const rows = (items.data ?? []) as Item[];
  const of = (report: string) => rows.filter((i) => i.report_id === report);
  return { ok: true, data: { previous: previous.data as { id: string; reference: string }, ...compareItems(of(before), of(now), hosts(previousId), hosts(e.id)) } };
}
