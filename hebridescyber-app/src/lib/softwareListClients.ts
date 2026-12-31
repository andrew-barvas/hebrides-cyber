// Which of an agency's clients a software parts list is for (migration 190),
// and what that client's lists say. Server only: every read and write names
// the account. A client is a label, so this gives nobody access to a list.
import type { SupabaseClient } from "@supabase/supabase-js";
import { clientWithHosts, type ClientFailure } from "./clients";
import { loadFlawStatements } from "./softwareFlawStatementStore";
import { PART_JUSTIFICATION_LABELS, placeFlaws, type FlawStatement } from "./softwareFlawStatements";
import { SOFTWARE_LIST_SUMMARY_COLUMNS, loadSoftwareLists, type SoftwareListRow } from "./softwareLists";

export type ClientSoftware = { lists: number; /** Parts with a known flaw nobody has set aside. */ openParts: number; /** Flaws being exploited, counted once a list. */ exploited: number; /** Lists with no result yet: not the same as no flaws. */ notChecked: number };

/** Makes a list one client's, or nobody's. */
export async function chooseListClient(db: SupabaseClient, ownerId: string, listId: string, clientId: string | null): Promise<{ ok: true; list: SoftwareListRow; client: string | null } | ClientFailure> {
  let client: string | null = null;
  if (clientId !== null) {
    const known = await clientWithHosts(db, ownerId, clientId);
    if (!known.ok) return known;
    if (known.archivedAt) return { ok: false, status: 409, error: "This client is archived. Bring them back first." };
    client = known.name;
  }
  const { data, error } = await db.from("software_lists").update({ client_id: clientId }).eq("id", listId).eq("owner", ownerId).select(SOFTWARE_LIST_SUMMARY_COLUMNS).maybeSingle();
  if (error) return { ok: false, status: 500, error: error.message };
  return data ? { ok: true, list: data as unknown as SoftwareListRow, client } : { ok: false, status: 404, error: "That list wasn't found." };
}

async function readAll(db: SupabaseClient, ownerId: string): Promise<{ ok: true; lists: SoftwareListRow[]; said: FlawStatement[] } | { ok: false; error: string }> {
  const [{ lists, error }, said] = await Promise.all([loadSoftwareLists(db, ownerId), loadFlawStatements(db, ownerId)]);
  if (error) return { ok: false, error: error.message };
  return said.ok ? { ok: true, lists, said: said.rows } : { ok: false, error: said.error.message };
}

/** By client. Null when it couldn't be read, which is not the same as no lists. */
export async function softwareByClient(db: SupabaseClient, ownerId: string, now: Date = new Date()): Promise<Map<string, ClientSoftware> | null> {
  const read = await readAll(db, ownerId);
  if (!read.ok) return null;
  const by = new Map<string, ClientSoftware>();
  for (const l of read.lists) {
    if (!l.client_id) continue;
    const sum = by.get(l.client_id) ?? { lists: 0, openParts: 0, exploited: 0, notChecked: 0 };
    by.set(l.client_id, sum);
    sum.lists++;
    if (!l.result) {
      sum.notChecked++;
      continue;
    }
    const { openParts, counted } = placeFlaws(l.id, l.result, read.said, now);
    sum.openParts += openParts;
    for (const id of counted) if (l.result.flaws[id].exploited) sum.exploited++;
  }
  return by;
}

export const CLIENT_LIST_HEADER = ["Parts list", "Part", "Version", "From", "Flaw", "Severity", "Being exploited", "Status", "Reason given", "Fixed in", "Checked", "Parts not checked"];

/** For the handover file: one row a flaw, and one for a list with none or no check. A failed read is a failure, never a short file. */
export async function clientListRows(db: SupabaseClient, ownerId: string, clientId: string, now: Date): Promise<{ ok: true; rows: string[][] } | ClientFailure> {
  const read = await readAll(db, ownerId);
  if (!read.ok) return { ok: false, status: 500, error: read.error };
  const rows: string[][] = [];
  for (const l of read.lists.filter((x) => x.client_id === clientId)) {
    const r = l.result;
    const notChecked = String(Math.max(0, l.total_parts - (r?.checked ?? 0)));
    const bare = (status: string, checked: string) => rows.push([l.name, "", "", "", "", "", "", status, "", "", checked, notChecked]);
    if (!r) {
      bare("Not checked: this doesn't mean the parts are safe", "");
      continue;
    }
    const checked = `${l.checked_at?.slice(0, 10) ?? ""}${l.check_failed_at ? " (a later check failed)" : ""}`;
    if (r.affected.length === 0) {
      bare("No known flaws in the parts checked", checked);
      continue;
    }
    const { place } = placeFlaws(l.id, r, read.said, now);
    for (const p of r.affected) {
      for (const id of p.flaws) {
        const f = r.flaws[id];
        const { state, statement } = place(p, id);
        const aside = state === "set_aside" ? statement : null;
        rows.push([
          l.name, p.n, p.v, p.e, f.cves[0] ?? id, f.severity ?? "Not known",
          r.exploitedKnown ? (f.exploited ? "Yes" : "No") : "Not known",
          aside ? `Set aside until ${aside.review_on}, not fixed` : "Known flaw",
          aside ? `${PART_JUSTIFICATION_LABELS[aside.justification]}: ${aside.detail}` : "",
          p.fixed ?? "", checked, notChecked,
        ]);
      }
    }
  }
  return { ok: true, rows };
}
