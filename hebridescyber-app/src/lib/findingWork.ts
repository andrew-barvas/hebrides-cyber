// Work statuses (in progress, mitigated, awaiting validation) and comments on
// findings, migration 091. What the statuses mean, and how they sit beside
// triage and the scanner, is decided in findingStatus.ts; this file holds the
// row shapes, input rules and the loaders. Both tables are keyed like
// finding_triage: (owner, target host, checkId). Loaders never throw, and
// before migration 091 they report `available: false` with no rows.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { isWorkStatus, type WorkStatus } from "./findingStatus";
import { readAllRows } from "./pagedRead";

export const WORK_STATUS_COLUMNS = "owner, target_host, check_id, status, set_by, set_at";

export type WorkStatusRow = {
  owner: string;
  target_host: string;
  check_id: string;
  status: WorkStatus;
  set_by: string | null;
  set_at: string;
};

export type Loaded<T> = { rows: T[]; available: boolean; error: string | null };

const findingKey = (host: string, checkId: string) => `${host.toLowerCase()} ${checkId}`;

/** Every work-status row on the account. */
export async function loadWorkStatuses(supabaseAdmin: SupabaseClient, ownerId: string): Promise<Loaded<WorkStatusRow>> {
  try {
    const read = await readAllRows<WorkStatusRow & { id: string }>(() => supabaseAdmin.from("finding_work_status").select(`id, ${WORK_STATUS_COLUMNS}`).eq("owner", ownerId));
    if (!read.ok) {
      if (isMissingSchemaError(read.error)) return { rows: [], available: false, error: null };
      return { rows: [], available: true, error: read.error.message };
    }
    return { rows: read.rows.filter((r) => isWorkStatus(r.status)), available: true, error: null };
  } catch (err) {
    return { rows: [], available: true, error: (err as Error).message };
  }
}

export type WorkStatusIndex = { get(host: string, checkId: string): WorkStatusRow | undefined };

export function buildWorkStatusIndex(rows: WorkStatusRow[]): WorkStatusIndex {
  const map = new Map(rows.map((r) => [findingKey(r.target_host, r.check_id), r]));
  return { get: (host, checkId) => map.get(findingKey(host, checkId)) };
}

// ---------------------------------------------------------------------------
// Comments
// ---------------------------------------------------------------------------

/** Matches the CHECK in migration 091 (characters, after trimming). */
export const COMMENT_MAX = 2000;
/** The most comments one finding returns, newest kept. */
export const COMMENTS_PER_FINDING_MAX = 200;

export const COMMENT_COLUMNS = "id, owner, target_host, check_id, author, body, created_at";

export type CommentRow = {
  id: string;
  owner: string;
  target_host: string;
  check_id: string;
  author: string | null;
  body: string;
  created_at: string;
};

/** A comment as the API returns it. `mine` decides whether Delete is offered. */
export type FindingComment = {
  id: string;
  body: string;
  createdAt: string;
  authorEmail: string | null;
  mine: boolean;
};

/**
 * The comment text to store, or why it can't be stored. Plain text only: it
 * is rendered as text, never as HTML, so nothing is stripped except
 * surrounding whitespace and characters Postgres text can't hold (NUL) or
 * that only serve to hide text (other C0 controls except tab and newline).
 */
export function normaliseCommentBody(input: unknown): { ok: true; body: string } | { ok: false; error: string } {
  if (typeof input !== "string") return { ok: false, error: "body: is required" };
  const body = input.replace(/\r\n?/g, "\n").replace(/[\u0000-\u0008\u000b-\u001f\u007f]/g, "").trim();
  if (!body) return { ok: false, error: "body: must not be empty" };
  if (Array.from(body).length > COMMENT_MAX) return { ok: false, error: `body: must be ${COMMENT_MAX} characters or fewer` };
  return { ok: true, body };
}

export function toFindingComment(row: CommentRow, callerId: string, emails: ReadonlyMap<string, string>): FindingComment {
  return {
    id: row.id,
    body: row.body,
    createdAt: row.created_at,
    authorEmail: row.author ? emails.get(row.author) ?? null : null,
    mine: row.author !== null && row.author === callerId,
  };
}

/** How many comments each finding on the account has, keyed `${host} ${checkId}`. */
export async function loadCommentCounts(supabaseAdmin: SupabaseClient, ownerId: string): Promise<Map<string, number>> {
  const counts = new Map<string, number>();
  try {
    const read = await readAllRows<{ id: string; target_host: string; check_id: string }>(() => supabaseAdmin.from("finding_comments").select("id, target_host, check_id").eq("owner", ownerId));
    if (!read.ok) return counts;
    for (const r of read.rows) {
      const key = findingKey(r.target_host, r.check_id);
      counts.set(key, (counts.get(key) ?? 0) + 1);
    }
  } catch {
    // Counts are decoration: no table, no counts.
  }
  return counts;
}
