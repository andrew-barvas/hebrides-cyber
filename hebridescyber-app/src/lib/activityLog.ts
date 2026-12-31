// An account's own activity log: read by audit_logs.owner (migration 094), so
// it holds the rows recorded for that account and no other. auditCatalogue.ts
// decides which actions and details go out. Used by the activity page
// (/api/account/activity), the download (/api/account/audit-export) and the
// API that a customer's own tools collect it from (/api/v1/activity).
import type { SupabaseClient } from "@supabase/supabase-js";
import type { ActivityArea } from "./activityAreas";
import { actionsIn, shownAction } from "./auditCatalogue";
import { isMissingSchemaError } from "./dbErrors";
import { PAGE_ROWS } from "./pagedRead";
import { accountRole } from "./teamAccess";

export type AuditRow = {
  id: string;
  created_at: string;
  action: string;
  actor: string | null;
  actor_email: string | null;
  resource_type: string | null;
  resource_id: string | null;
  metadata: Record<string, unknown> | null;
};
export type ActivityRow = AuditRow & { area: ActivityArea; what: string; who: string };
export type ActivityCursor = { at: string; id: string };
export type ActivityWindow = { from: string; to: string };

const COLUMNS = "id, created_at, action, actor, actor_email, resource_type, resource_id, metadata";
const STAFF = "Hebrides Cyber";
const TESTER = "Testing team";
const AUTOMATIC = "Hebrides Cyber (automatic)";
/** The least to read at once, so a run of hidden events doesn't take a query each. */
const MIN_READ = 200;

/** Who may read an account's activity: its owner, and its team's admins and auditors. */
const READERS = new Set(["owner", "admin", "auditor"]);

/** Throws when the team can't be read. */
export async function mayReadActivity(supabase: SupabaseClient, callerId: string, ownerId: string): Promise<boolean> {
  const role = await accountRole(supabase, callerId, ownerId);
  return role !== null && READERS.has(role);
}

const ADDRESS_KEYS = new Set(["url", "endpoint", "loginUrl", "target_url"]);

function site(value: unknown): string | undefined {
  try {
    const u = new URL(String(value));
    return u.protocol === "https:" || u.protocol === "http:" ? u.origin : undefined;
  } catch {
    return undefined;
  }
}

/** Without the account's own id, at any depth, and with addresses cut to their site. */
function clean(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(clean);
  if (value === null || typeof value !== "object") return value;
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) {
    if (k === "owner") continue;
    const kept = ADDRESS_KEYS.has(k) ? site(v) : clean(v);
    if (kept !== undefined) out[k] = kept;
  }
  return out;
}

/** One row as its account sees it, or null for one it isn't shown. */
export function readableActivity(row: AuditRow, staff: ReadonlySet<string>, ownerId: string, testers: ReadonlySet<string> = new Set()): ActivityRow | null {
  const entry = shownAction(row.action);
  if (!entry) return null;
  const given = row.metadata ?? {};
  const listed = entry.details === "all" ? given : Object.fromEntries(entry.details.filter((k) => given[k] !== undefined && given[k] !== null).map((k) => [k, given[k]]));
  const metadata = clean(listed) as Record<string, unknown>;
  const byStaff = row.actor !== null && row.actor !== ownerId && staff.has(row.actor);
  // Only for testing: the same person may do other things here as a member of the team.
  const byTester = !byStaff && entry.area === "testing" && row.actor !== null && row.actor !== ownerId && testers.has(row.actor);
  const nobody = entry.by !== undefined || byStaff || byTester || row.actor === null;
  const who = entry.by === "link" ? "Someone with the link" : entry.by === "system" ? AUTOMATIC : byStaff ? STAFF : byTester ? TESTER : row.actor === null ? (row.actor_email ?? AUTOMATIC) : (row.actor_email ?? "A person whose address wasn't recorded");
  return {
    id: row.id,
    created_at: row.created_at,
    action: row.action,
    actor: nobody ? null : row.actor,
    actor_email: entry.by !== undefined || byStaff || byTester ? null : row.actor_email,
    resource_type: row.resource_type,
    resource_id: row.resource_id,
    metadata: Object.keys(metadata).length > 0 ? metadata : null,
    area: entry.area,
    what: entry.label,
    who,
  };
}

const writeCursor = (r: AuditRow): string => Buffer.from(JSON.stringify([r.created_at, r.id])).toString("base64url");

/** Checked character by character, because it goes into a filter. */
export function readCursor(raw: string): ActivityCursor | null {
  try {
    const v: unknown = JSON.parse(Buffer.from(raw, "base64url").toString("utf8"));
    if (!Array.isArray(v) || v.length !== 2) return null;
    const [at, id] = v;
    if (typeof at !== "string" || !/^\d{4}-\d{2}-\d{2}T[\d:.]{5,20}(Z|[+-]\d{2}:\d{2})$/.test(at)) return null;
    if (typeof id !== "string" || !/^[0-9a-f-]{36}$/i.test(id)) return null;
    return { at, id };
  } catch {
    return null;
  }
}

export type ActivityQuery = { window: ActivityWindow; limit: number; area?: ActivityArea; prefix?: string; after?: ActivityCursor | null };

/** The newest `limit` events the account is shown, and where the next page starts (null at the end). */
export async function loadActivity(supabase: SupabaseClient, ownerId: string, q: ActivityQuery): Promise<{ ok: true; rows: ActivityRow[]; next: string | null } | { ok: false; error: string }> {
  const kept: AuditRow[] = [];
  let after = q.after ?? null;
  let more = false;
  while (!more) {
    let query = supabase.from("audit_logs").select(COLUMNS).eq("owner", ownerId).gte("created_at", q.window.from).lte("created_at", q.window.to);
    if (q.area) query = query.in("action", actionsIn(q.area));
    if (q.prefix) query = query.like("action", `${q.prefix}%`);
    // By position, not by row number, so events recorded meanwhile move nothing.
    if (after) query = query.or(`created_at.lt."${after.at}",and(created_at.eq."${after.at}",id.gt."${after.id}")`);
    const { data, error } = await query
      .order("created_at", { ascending: false })
      .order("id", { ascending: true })
      .limit(Math.min(PAGE_ROWS, Math.max(q.limit + 1, MIN_READ)));
    if (error) return { ok: false, error: error.message };
    const page = (data ?? []) as AuditRow[];
    if (page.length === 0) break;
    for (const r of page) {
      if (!shownAction(r.action)) continue;
      if (kept.length === q.limit) {
        more = true;
        break;
      }
      kept.push(r);
    }
    const last = page[page.length - 1];
    after = { at: last.created_at, id: last.id };
  }
  const named = await nameThem(supabase, ownerId, kept);
  return named.ok ? { ok: true, rows: named.rows, next: more ? writeCursor(kept[kept.length - 1]) : null } : named;
}

/** The most events one API reply holds. */
export const ACTIVITY_API_MAX = 500;
/**
 * How old an event must be before the API gives it. One is stamped when its
 * change starts and seen when it's saved, so a newer one can show first, and a
 * tool that carried on from that would never see the older.
 */
export const ACTIVITY_SETTLE_SECONDS = 60;

export type ActivitySinceQuery = { from: string; until: string; limit: number; area?: ActivityArea; after?: ActivityCursor | null };

/**
 * The oldest `limit` events the account is shown, from `from` or after a cursor,
 * and before `until`. `last` is the last one given: null when there are none.
 * It never points at a hidden event, which would say that one happened.
 */
export async function loadActivitySince(supabase: SupabaseClient, ownerId: string, q: ActivitySinceQuery): Promise<{ ok: true; rows: ActivityRow[]; last: string | null; more: boolean } | { ok: false; error: string }> {
  const kept: AuditRow[] = [];
  let after = q.after ?? null;
  let more = false;
  while (!more) {
    let query = supabase.from("audit_logs").select(COLUMNS).eq("owner", ownerId).lt("created_at", q.until);
    if (q.area) query = query.in("action", actionsIn(q.area));
    query = after ? query.or(`created_at.gt."${after.at}",and(created_at.eq."${after.at}",id.gt."${after.id}")`) : query.gte("created_at", q.from);
    const { data, error } = await query
      .order("created_at", { ascending: true })
      .order("id", { ascending: true })
      .limit(Math.min(PAGE_ROWS, Math.max(q.limit + 1, MIN_READ)));
    if (error) return { ok: false, error: error.message };
    const page = (data ?? []) as AuditRow[];
    if (page.length === 0) break;
    for (const r of page) {
      if (!shownAction(r.action)) continue;
      if (kept.length === q.limit) {
        more = true;
        break;
      }
      kept.push(r);
    }
    const last = page[page.length - 1];
    after = { at: last.created_at, id: last.id };
  }
  const named = await nameThem(supabase, ownerId, kept);
  return named.ok ? { ok: true, rows: named.rows, last: kept.length > 0 ? writeCursor(kept[kept.length - 1]) : null, more } : named;
}

/** Each event as its account sees it, with our staff and testers told apart from its own people. */
async function nameThem(supabase: SupabaseClient, ownerId: string, kept: AuditRow[]): Promise<{ ok: true; rows: ActivityRow[] } | { ok: false; error: string }> {
  const people = [...new Set(kept.flatMap((r) => (r.actor && r.actor !== ownerId ? [r.actor] : [])))];
  const staff = new Set<string>();
  const testers = new Set<string>();
  for (let i = 0; i < people.length; i += 100) {
    const { data, error } = await supabase.from("users").select("id").eq("is_admin", true).in("id", people.slice(i, i + 100));
    if (error) return { ok: false, error: error.message };
    for (const u of (data ?? []) as Array<{ id: string }>) staff.add(u.id);
    // Past assignments too: what they did stays the testing team's.
    const tested = await supabase.from("engagement_tester_access").select("tester_id").eq("owner", ownerId).in("tester_id", people.slice(i, i + 100));
    if (tested.error && !isMissingSchemaError(tested.error)) return { ok: false, error: tested.error.message };
    for (const t of (tested.data ?? []) as Array<{ tester_id: string }>) testers.add(t.tester_id);
  }
  return { ok: true, rows: kept.map((r) => readableActivity(r, staff, ownerId, testers)!) };
}
