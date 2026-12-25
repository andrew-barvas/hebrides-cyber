// Kept copies of published reports, for Exploit (migration 121) and Lookout
// (migration 124): the exact text and its SHA-256, numbered from 1. A database
// trigger refuses any change to a kept copy.
import { createHash } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";
import { isMissingSchemaError } from "./dbErrors";

export type VersionTable = "engagement_report_versions" | "lookout_report_versions";
export type ReportVersion = { version: number; sha256: string; published_at: string; content_deleted_at: string | null };

const UNIQUE_VIOLATION = "23505";

export const sha256Hex = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");

/** Adds the next version. `onlyIfChanged`: the newest one is returned instead when it says the same. */
export async function addReportVersion(
  admin: SupabaseClient,
  table: VersionTable,
  v: { reportId: string; content: string; columns: Record<string, unknown>; actorId: string; now: Date; onlyIfChanged?: boolean },
): Promise<Loaded<{ version: number; sha256: string }>> {
  const sha256 = sha256Hex(v.content);
  // Twice, in case another tab published in between and took the number.
  for (let attempt = 0; ; attempt++) {
    const last = await admin.from(table).select("version, sha256").eq("report_id", v.reportId).order("version", { ascending: false }).limit(1).maybeSingle();
    if (last.error) return { ok: false, error: last.error };
    const newest = last.data as { version: number; sha256: string } | null;
    if (v.onlyIfChanged && newest?.sha256 === sha256) return { ok: true, data: { version: newest.version, sha256 } };
    const version = (newest?.version ?? 0) + 1;
    const { error } = await admin.from(table).insert({ report_id: v.reportId, ...v.columns, version, content: v.content, sha256, published_at: v.now.toISOString(), created_by: v.actorId });
    if (!error) return { ok: true, data: { version, sha256 } };
    if (error.code !== UNIQUE_VIOLATION || attempt > 0) return { ok: false, error };
  }
}

/** Newest first, without the content. */
export async function listVersions(admin: SupabaseClient, table: VersionTable, reportId: string): Promise<Loaded<ReportVersion[]>> {
  const { data, error } = await admin.from(table).select("version, sha256, published_at, content_deleted_at").eq("report_id", reportId).order("version", { ascending: false });
  if (isMissingSchemaError(error)) return { ok: true, data: [] };
  return error ? { ok: false, error } : { ok: true, data: (data ?? []) as ReportVersion[] };
}

/** One version's file, byte for byte: the newest when no number is given. Null when there is none, or its content has been deleted. */
export async function openVersion(admin: SupabaseClient, table: VersionTable, reportId: string, version?: number): Promise<Loaded<{ version: number; content: string; sha256: string } | null>> {
  const query = admin.from(table).select("version, content, sha256").eq("report_id", reportId);
  const { data, error } = await (version === undefined ? query.order("version", { ascending: false }).limit(1) : query.eq("version", version)).maybeSingle();
  // Before the migration there can be no copy. Keeping one still fails.
  if (isMissingSchemaError(error)) return { ok: true, data: null };
  if (error) return { ok: false, error };
  const row = data as { version: number; content: string | null; sha256: string } | null;
  if (!row || row.content === null) return { ok: true, data: null };
  // The trigger refuses a change, so this only fires if something is badly wrong. Never hand it over as the original.
  if (sha256Hex(row.content) !== row.sha256) return { ok: false, error: { message: "a kept report version no longer matches its fingerprint" } };
  return { ok: true, data: { version: row.version, content: row.content, sha256: row.sha256 } };
}
