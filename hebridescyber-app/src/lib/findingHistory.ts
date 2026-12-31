// One finding's history: when scans found it, lost it and found it again, and
// what people decided, assigned and changed in between. Read from
// finding_lifecycle and the audit log (migration 135 indexes it), so nothing
// new is stored and it goes back as far as the audit log does (12 months,
// auditRetention.ts).
//
// Every audit query names the account inside the filter: the same address can
// be in two accounts, and neither may see the other's entries.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { FINDING_STATUS_LABELS, type FindingStatus } from "./findingStatus";

/** `by` is null for something a scan did. `reason` is what the person wrote for a decision. */
export type FindingHistoryEntry = { at: string; text: string; by: string | null; reason?: string };
type DbError = { code?: string; message: string };
export type FindingHistory = { ok: true; entries: FindingHistoryEntry[] } | { ok: false; error: DbError };

const LIMIT = 200;
/** The audit log keeps this much of a reason (status.ts and triage.ts). */
const REASON_KEPT = 200;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const FORMER = "A former team member";
const FOUND = "First found by a scan";
const GONE = "No longer found by a scan";

type Item = { owner?: string; host?: string; check_id?: string; state?: string; reason?: string; first_seen_at?: string; resolved_at?: string; found_at?: string };
type Meta = Item & { items?: Item[]; from?: string; to?: string; assignee?: string };
type LogRow = { id: string; created_at: string; action: string; actor_email: string | null; metadata: Meta | null };

const label = (status: string | undefined) => FINDING_STATUS_LABELS[status as FindingStatus] ?? "another status";

export async function loadFindingHistory(supabase: SupabaseClient, ownerId: string, host: string, checkId: string): Promise<FindingHistory> {
  const about = { owner: ownerId, host, check_id: checkId };
  const logs = () => supabase.from("audit_logs").select("id, created_at, action, actor_email, metadata").eq("resource_type", "finding");
  const [lifecycle, listed, single, older] = await Promise.all([
    supabase.from("finding_lifecycle").select("first_seen_at, resolved_at").eq("owner", ownerId).eq("target_host", host).eq("check_id", checkId).maybeSingle(),
    logs().contains("metadata", { items: [about] }).order("created_at", { ascending: false }).limit(LIMIT),
    logs().contains("metadata", about).order("created_at", { ascending: false }).limit(LIMIT),
    // Assignments used to name neither the account nor, in bulk, the finding,
    // so old bulk ones and unassignments can't be matched (the page says so). Only the account's owner can assign, so the actor is the account.
    logs().eq("action", "finding.assigned").eq("actor", ownerId).eq("resource_id", `${host}/${checkId}`).order("created_at", { ascending: false }).limit(LIMIT),
  ]);
  if (lifecycle.error && !isMissingSchemaError(lifecycle.error)) return { ok: false, error: lifecycle.error };
  for (const r of [listed, single, older]) if (r.error) return { ok: false, error: r.error };

  const rows = [...new Map([listed, single, older].flatMap((r) => (r.data ?? []) as LogRow[]).map((r) => [r.id, r])).values()];
  const people = await emailsOf(supabase, rows.map((r) => r.metadata?.assignee));
  if (!people.ok) return people;

  const entries: FindingHistoryEntry[] = [];
  const seen = lifecycle.data as { first_seen_at: string; resolved_at: string | null } | null;
  let firstSeen = seen?.first_seen_at ?? null;
  if (seen?.resolved_at) entries.push({ at: seen.resolved_at, text: GONE, by: null });

  for (const row of rows) {
    const meta = row.metadata ?? {};
    const item = meta.items?.find((i) => i.owner === ownerId && i.host === host && i.check_id === checkId);
    const add = (text: string, reason?: string) => entries.push({ at: row.created_at, text, by: row.actor_email ?? FORMER, ...(reason ? { reason: reason.length >= REASON_KEPT ? `${reason}…` : reason } : {}) });
    switch (row.action) {
      case "finding.triaged":
        add(`Marked ${label(item?.state)}`, item?.reason);
        break;
      case "finding.untriaged":
        add(`Decision removed (was ${label(item?.state)})`);
        break;
      case "finding.status_changed":
        add(`Moved from ${label(meta.from)} to ${label(meta.to)}`, meta.reason);
        break;
      case "finding.assigned":
        add(`Assigned to ${people.emails.get(meta.assignee ?? "") ?? "a former team member"}`);
        break;
      case "finding.unassigned":
        add("Unassigned");
        break;
      case "finding.comment_added":
        add("Comment added");
        break;
      case "finding.comment_deleted":
        add("Comment deleted");
        break;
      case "finding.file_added":
        add("File attached");
        break;
      case "finding.file_deleted":
        add("File deleted");
        break;
      case "finding.reopened":
        entries.push({ at: item?.found_at ?? row.created_at, text: "Found again by a scan", by: null });
        if (item?.resolved_at) entries.push({ at: item.resolved_at, text: GONE, by: null });
        if (item?.first_seen_at && (!firstSeen || Date.parse(item.first_seen_at) < Date.parse(firstSeen))) firstSeen = item.first_seen_at;
        break;
    }
  }
  if (firstSeen) entries.push({ at: firstSeen, text: FOUND, by: null });
  return { ok: true, entries: entries.sort((a, b) => Date.parse(b.at) - Date.parse(a.at)) };
}

async function emailsOf(supabase: SupabaseClient, ids: Array<string | undefined>): Promise<{ ok: true; emails: Map<string, string> } | { ok: false; error: DbError }> {
  // An erased person's id reads "[erased]", which the database would refuse.
  const known = [...new Set(ids.filter((id): id is string => Boolean(id && UUID.test(id))))];
  if (known.length === 0) return { ok: true, emails: new Map() };
  const { data, error } = await supabase.from("users").select("id, email").in("id", known);
  if (error) return { ok: false, error };
  return { ok: true, emails: new Map(((data ?? []) as Array<{ id: string; email: string | null }>).flatMap((u) => (u.email ? [[u.id, u.email] as const] : []))) };
}
