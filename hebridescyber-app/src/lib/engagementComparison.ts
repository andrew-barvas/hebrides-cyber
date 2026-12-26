// What changed between a penetration test and the one it repeats (migration 141).
//
// Both sides come from the published reports, so it only ever says what the
// customer has already been shown. "Fixed" is only said of a finding a retest
// showed to be fixed. Why another isn't in this report isn't recorded (its
// check may not have run), so it is only said to be missing from it.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import type { Loaded } from "./engagementProgress";
import type { ComparedFinding, Comparison } from "./engagementComparisonText";
import { SEVERITIES, type FindingSeverity } from "./findingsView";

type Item = { report_id: string; host: string; check_id: string; title: string; severity: FindingSeverity; outcome: string; retest_status: string };

/** Our testers' own findings get a new id each time, so they are matched by title. */
const byHand = (i: Item) => i.check_id.startsWith("manual:");
const keyOf = (i: Item) => `${i.host} ${byHand(i) ? `by hand: ${i.title.toLowerCase().replace(/\s+/g, " ").trim()}` : i.check_id}`;
const byWorst = (a: ComparedFinding, b: ComparedFinding) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.title.localeCompare(b.title);
const byKey = (items: readonly Item[]) => new Map(items.map((i) => [keyOf(i), i]));

export function compareItems(before: readonly Item[], now: readonly Item[], hostsBefore: ReadonlySet<string>, hostsNow: ReadonlySet<string>): Omit<Comparison, "previous"> {
  const [listedBefore, listedNow] = [byKey(before), byKey(now)];
  const was = byKey(before.filter((i) => i.outcome === "confirmed"));
  const is = byKey(now.filter((i) => i.outcome === "confirmed"));
  const show = (i: Item, note: ComparedFinding["note"]): ComparedFinding => ({ host: i.host, title: i.title, severity: i.severity, note });
  const out: Omit<Comparison, "previous"> = { still: [], new: [], gone: [] };

  for (const [k, i] of is) {
    const old = was.get(k);
    if (i.retest_status === "fixed") out.gone.push(show(i, old ? "fixed" : "found_and_fixed"));
    else if (old) out.still.push(show(i, old.retest_status === "fixed" ? "came_back" : "none"));
    else out.new.push(show(i, listedBefore.has(k) ? "listed_before" : !hostsBefore.has(i.host) ? "new_system" : byHand(i) ? "by_hand" : "none"));
  }
  for (const [k, i] of was) {
    if (is.has(k)) continue;
    const outcome = listedNow.get(k)?.outcome;
    out.gone.push(
      show(
        i,
        i.retest_status === "fixed" ? "fixed"
        : !hostsNow.has(i.host) ? "not_in_scope"
        : outcome === "not_tested" || outcome === "not_confirmed" || outcome === "false_positive" ? outcome
        : byHand(i) ? "by_hand"
        : "not_reported",
      ),
    );
  }
  return { still: out.still.sort(byWorst), new: out.new.sort(byWorst), gone: out.gone.sort(byWorst) };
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
