// One account's open findings, filtered and in order. GET /api/findings, GET
// /api/v1/findings and the assistant's tools (src/lib/assistant) all ask here,
// so "what to fix first" is the same list wherever it is read.
import type { SupabaseClient } from "@supabase/supabase-js";
import { buildHostSignals, loadTargetContexts, rankFindings, type PrioritisedFinding, type TargetContextResult } from "./estatePriority";
import { applyFilters, compareFindings, loadFindingsView, type FindingRow, type FindingsQuery, type FindingsViewData } from "./findingsView";

export type FoundFindings =
  | {
      ok: true;
      data: FindingsViewData;
      /** Null unless the sort is "priority". */
      targets: TargetContextResult | null;
      /** Every match, not yet paged. Rows carry `priority` when the sort is "priority". */
      filtered: Array<FindingRow | PrioritisedFinding>;
    }
  | { ok: false; error: string };

export async function queryFindings(sb: SupabaseClient, ownerId: string, query: Pick<FindingsQuery, "filters" | "sort">): Promise<FoundFindings> {
  const [loaded, targets] = await Promise.all([loadFindingsView(sb, ownerId), query.sort === "priority" ? loadTargetContexts(sb, ownerId) : null]);
  if (!loaded.ok) return loaded;
  const { data } = loaded;
  const matching = applyFilters(data.rows, query.filters);
  // Ranked rows keep every findingsView field, so CSV, grouping and paging work on either order.
  const filtered = targets ? rankFindings(matching, targets.contexts, buildHostSignals(data.detailByHost)) : matching.sort(compareFindings);
  return { ok: true, data, targets, filtered };
}
