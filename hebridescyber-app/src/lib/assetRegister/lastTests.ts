// When each website was last in one of our penetration tests, for the register.
// A test counts once its report is published, and only for the systems still in
// its scope: one left out, or taken out part-way, doesn't count as tested. We
// know only about our own tests, so a page must not say "never tested".
import type { SupabaseClient } from "@supabase/supabase-js";
import { chunk, readAllRows, type ReadError } from "../pagedRead";

/** Days as YYYY-MM-DD. `on` is when the report was published. */
export type LastTest = { on: string; retestedOn: string | null; reference: string; engagementId: string };
export type LastTestsRead = { ok: true; byHost: Map<string, LastTest> } | { ok: false; error: ReadError };

const day = (iso: string) => iso.slice(0, 10);

export async function loadLastTests(sb: SupabaseClient, ownerId: string): Promise<LastTestsRead> {
  const byHost = new Map<string, LastTest>();
  const reports = await readAllRows<{ id: string; engagement_id: string; published_at: string }>(() =>
    sb.from("engagement_reports").select("id, engagement_id, published_at").eq("owner", ownerId).in("status", ["published", "acknowledged"]).not("published_at", "is", null),
  );
  if (!reports.ok) return reports;
  if (reports.rows.length === 0) return { ok: true, byHost };

  const retests = (async () => {
    const rows: Array<{ id: string; report_id: string; host: string; retested_at: string }> = [];
    for (const ids of chunk(reports.rows.map((r) => r.id))) {
      const read = await readAllRows<(typeof rows)[number]>(() => sb.from("engagement_report_items").select("id, report_id, host, retested_at").in("report_id", ids).not("retested_at", "is", null));
      if (!read.ok) return read;
      rows.push(...read.rows);
    }
    return { ok: true as const, rows };
  })();
  const [names, scope, items] = await Promise.all([
    readAllRows<{ id: string; reference: string }>(() => sb.from("engagements").select("id, reference").eq("owner", ownerId)),
    readAllRows<{ id: string; engagement_id: string; host: string }>(() => sb.from("engagement_scope_hosts").select("id, engagement_id, host").eq("owner", ownerId).eq("included", true).is("removed_at", null)),
    retests,
  ]);
  if (!names.ok) return names;
  if (!scope.ok) return scope;
  if (!items.ok) return items;

  const reference = new Map(names.rows.map((e) => [e.id, e.reference]));
  const reportOf = new Map(reports.rows.map((r) => [r.engagement_id, r]));
  const retested = new Map<string, string>();
  for (const i of items.rows) {
    const key = `${i.report_id} ${i.host}`;
    if (i.retested_at > (retested.get(key) ?? "")) retested.set(key, i.retested_at);
  }
  for (const s of scope.rows) {
    const report = reportOf.get(s.engagement_id);
    if (!report || day(report.published_at) < (byHost.get(s.host)?.on ?? "")) continue;
    const again = retested.get(`${report.id} ${s.host}`);
    byHost.set(s.host, { on: day(report.published_at), retestedOn: again ? day(again) : null, reference: reference.get(s.engagement_id) ?? "", engagementId: s.engagement_id });
  }
  return { ok: true, byHost };
}
