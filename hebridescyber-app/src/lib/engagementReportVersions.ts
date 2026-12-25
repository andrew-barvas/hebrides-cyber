// Every published engagement report, kept exactly as it was (migration 121): the
// JSON file the customer could download that day, and its SHA-256. A correction
// adds the next version. The content is deleted with the engagement's evidence;
// the fingerprint stays, so a copy the customer kept can still be checked.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Loaded } from "./engagementProgress";
import { engagementReportJson } from "./engagementReportJson";
import { loadEngagementReportForPdf } from "./engagementReportPdf";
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

export const listReportVersions = (admin: SupabaseClient, reportId: string) => listVersions(admin, TABLE, reportId);

export async function openReportVersion(admin: SupabaseClient, reportId: string, version: number): Promise<Loaded<{ content: string; sha256: string } | null>> {
  const got = await openVersion(admin, TABLE, reportId, version);
  return got.ok && got.data ? { ok: true, data: { content: got.data.content, sha256: got.data.sha256 } } : (got as Loaded<null>);
}
