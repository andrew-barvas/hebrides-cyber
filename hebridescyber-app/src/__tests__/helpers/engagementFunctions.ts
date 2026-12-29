// Stand-ins for migration 176's functions, for the in-memory databases. They
// follow the same rules one call at a time; that edits and approvals take turns is
// tested against a real Postgres in tests/db/engagementEdits.db.test.ts.
type Row = Record<string, unknown>;
type Functions = Record<string, (args: Row) => unknown>;

let seq = 0;

export function addEngagementFunctions(functions: Functions, rows: (table: string) => Row[]): void {
  const edit = (a: Row, write: (engagement: Row) => Row) => {
    const e = rows("engagements").find((r) => r.id === a.p_engagement_id);
    if (!e) return { outcome: "not_found" };
    // A new engagement is booked: the column's default.
    if (!["booked", "scoped"].includes(String(e.state ?? "booked"))) return { outcome: "conflict" };
    const editors = (e.details_editors as unknown[] | undefined) ?? [];
    Object.assign(e, { details_version: Number(e.details_version ?? 0) + 1, details_changed_by: a.p_by, details_editors: [...new Set([...editors, a.p_by])] });
    return { outcome: "ok", ...write(e) };
  };
  const removeActive = (table: string, id: unknown, which: (r: Row) => boolean = () => true) => {
    const gone = rows(table).filter((r) => r.engagement_id === id && !r.removed_at && which(r));
    for (const r of gone) r.removed_at = "2026-12-10T00:00:00.000Z";
    return gone;
  };
  const add = (table: string, e: Row, by: unknown, columns: Row) => {
    const row = { id: `10000000-0000-4000-8000-${String(++seq).padStart(12, "0")}`, engagement_id: e.id, owner: e.owner, added_by: by, added_at: "2026-12-10T00:00:00.000Z", removed_at: null, ...columns };
    rows(table).push(row);
    return row;
  };
  const replace = (table: string, list: string) => (a: Row) =>
    edit(a, (e) => {
      removeActive(table, e.id);
      return { rows: (a[list] as Row[]).map((r) => add(table, e, a.p_by, r)) };
    });

  functions.change_engagement_scope = (a) =>
    edit(a, (e) => {
      const removed = removeActive("engagement_scope_hosts", e.id, (r) => (a.p_remove as string[]).includes(String(r.host))).map((r) => r.host);
      for (const h of a.p_add as Row[]) {
        removeActive("engagement_scope_hosts", e.id, (r) => r.host === h.host);
        add("engagement_scope_hosts", e, a.p_by, h);
      }
      return { removed };
    });
  functions.set_coverage_lists = (a) => {
    for (const e of rows("engagements")) if (e.id === a.p_engagement_id) e.coverage_lists = a.p_lists;
    return null;
  };
  functions.replace_engagement_contacts = replace("engagement_contacts", "p_contacts");
  functions.replace_engagement_windows = replace("engagement_testing_windows", "p_windows");
}
