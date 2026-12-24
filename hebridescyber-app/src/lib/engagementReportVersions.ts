// Every published engagement report, kept exactly as it was (migration 120): the
// JSON file the customer could download that day, and its SHA-256. A correction
// adds the next version. The content is deleted with the engagement's evidence;
// the fingerprint stays, so a copy the customer kept can still be checked.
import { createHash } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";
import { engagementReportJson } from "./engagementReportJson";
import { loadEngagementReportForPdf } from "./engagementReportPdf";

const UNIQUE_VIOLATION = "23505";

export const sha256Hex = (text: string): string => createHash("sha256").update(text, "utf8").digest("hex");

/** Keeps a copy of the report as it stands. Null data: there is no such report. */
export async function keepReportVersion(admin: SupabaseClient, reportId: string, actorId: string, now = new Date()): Promise<Loaded<{ version: number; sha256: string }>> {
  try {
    const loaded = await loadEngagementReportForPdf(admin, reportId);
    if (!loaded) return { ok: false, error: { message: "the report could not be read back" } };
    const content = JSON.stringify(engagementReportJson({ ...loaded, now }), null, 2);
    const sha256 = sha256Hex(content);
    // Twice, in case another tab published in between and took the number.
    for (let attempt = 0; ; attempt++) {
      const last = await admin.from("engagement_report_versions").select("version").eq("report_id", reportId).order("version", { ascending: false }).limit(1).maybeSingle();
      if (last.error) return { ok: false, error: last.error };
      const version = ((last.data as { version: number } | null)?.version ?? 0) + 1;
      const { error } = await admin
        .from("engagement_report_versions")
        .insert({ report_id: reportId, engagement_id: loaded.engagementId, owner: loaded.owner, version, content, sha256, published_at: now.toISOString(), created_by: actorId });
      if (!error) return { ok: true, data: { version, sha256 } };
      if (error.code !== UNIQUE_VIOLATION || attempt > 0) return { ok: false, error };
    }
  } catch (err) {
    return { ok: false, error: { message: (err as Error).message } };
  }
}

export type ReportVersion = { version: number; sha256: string; published_at: string; content_deleted_at: string | null };

/** Newest first, without the content. */
export async function listReportVersions(admin: SupabaseClient, reportId: string): Promise<Loaded<ReportVersion[]>> {
  const { data, error } = await admin.from("engagement_report_versions").select("version, sha256, published_at, content_deleted_at").eq("report_id", reportId).order("version", { ascending: false });
  return error ? { ok: false, error } : { ok: true, data: (data ?? []) as ReportVersion[] };
}

/** One version's file, byte for byte. Null when there is none, or its content has been deleted. */
export async function openReportVersion(admin: SupabaseClient, reportId: string, version: number): Promise<Loaded<{ content: string; sha256: string } | null>> {
  const { data, error } = await admin.from("engagement_report_versions").select("content, sha256").eq("report_id", reportId).eq("version", version).maybeSingle();
  if (error) return { ok: false, error };
  const row = data as { content: string | null; sha256: string } | null;
  if (!row || row.content === null) return { ok: true, data: null };
  // The trigger refuses a change, so this only fires if something is badly wrong. Never hand it over as the original.
  if (sha256Hex(row.content) !== row.sha256) return { ok: false, error: { message: "a kept report version no longer matches its fingerprint" } };
  return { ok: true, data: { content: row.content, sha256: row.sha256 } };
}
