// Every published engagement report, kept exactly as it was (migration 121): the
// JSON file the customer could download that day, and its SHA-256. A correction
// adds the next version. The content is deleted with the engagement's evidence;
// the fingerprint stays, so a copy the customer kept can still be checked.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";
import { engagementReportJson } from "./engagementReportJson";
import { loadEngagementReportForPdf, type EngagementPdfInput } from "./engagementReportPdf";
import { addReportVersion, listVersions, openVersion } from "./reportVersions";

export { sha256Hex, type ReportVersion } from "./reportVersions";

const TABLE = "engagement_report_versions";

/** Keeps a copy of the report as it stands. `publishedAt`: it is about to be published, and the copy says so. */
export async function keepReportVersion(admin: SupabaseClient, reportId: string, actorId: string, { now = new Date(), publishedAt }: { now?: Date; publishedAt?: string } = {}): Promise<Loaded<{ version: number; sha256: string }>> {
  try {
    const loaded = await loadEngagementReportForPdf(admin, reportId);
    if (!loaded) return { ok: false, error: { message: "the report could not be read back" } };
    const content = JSON.stringify(engagementReportJson({ ...loaded, ...(publishedAt ? { report: { ...loaded.report, status: "published" as const, published_at: publishedAt } } : {}), now }), null, 2);
    return await addReportVersion(admin, TABLE, { reportId, content, columns: { engagement_id: loaded.engagementId, owner: loaded.owner }, actorId, now });
  } catch (err) {
    return { ok: false, error: { message: (err as Error).message } };
  }
}

/** Which kept copy a download is. `matches`: null when that copy's file has been deleted, so it can't be compared. */
export type KeptVersion = { version: number; sha256: string; matches: boolean | null };

/** What the report says, without when this file was made or whether it has been read. */
function substance(file: Record<string, unknown>): string {
  const { generated_at: _made, report, ...rest } = file;
  return JSON.stringify({ ...rest, summary: (report as { summary?: string } | undefined)?.summary });
}

/**
 * The newest kept copy, and whether the report still says the same. Downloads are
 * made from the record as it is now, and the customer's answers about their own
 * defences change it without a new version, so each download says which it is.
 */
export async function versionOf(admin: SupabaseClient, reportId: string, input: EngagementPdfInput): Promise<Loaded<KeptVersion | null>> {
  const versions = await listReportVersions(admin, reportId);
  if (!versions.ok) return versions;
  const newest = versions.data[0];
  if (!newest) return { ok: true, data: null };
  const kept = await openReportVersion(admin, reportId, newest.version);
  if (!kept.ok) return kept;
  const matches = kept.data ? substance(JSON.parse(kept.data.content)) === substance(JSON.parse(JSON.stringify(engagementReportJson(input)))) : null;
  return { ok: true, data: { version: newest.version, sha256: newest.sha256, matches } };
}

export const listReportVersions = (admin: SupabaseClient, reportId: string) => listVersions(admin, TABLE, reportId);

export async function openReportVersion(admin: SupabaseClient, reportId: string, version: number): Promise<Loaded<{ content: string; sha256: string } | null>> {
  const got = await openVersion(admin, TABLE, reportId, version);
  return got.ok && got.data ? { ok: true, data: { content: got.data.content, sha256: got.data.sha256 } } : (got as Loaded<null>);
}
