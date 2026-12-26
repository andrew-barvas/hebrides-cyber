// Webhook events about scans, beyond scan.completed (docs/API.md, Webhooks):
//
//   scan.failed   a scan has failed for good, after any retries. Sent once per
//                 scan, whatever the owner's email switch says.
//   findings.new  a finished scan found something the one before it didn't.
//                 One event per scan, listing what's new and not triaged.
//
// "New" in the report means "not in the scan before", and the scan before may
// have been a lighter one that couldn't look: a nightly full scan after a quick
// one would announce the same findings every night. So findings.new also asks
// the finding's own history (findingLifecycle.ts) whether this scan opened it.
//
// Both go through the delivery queue (webhookQueue.ts), so a receiver that is
// down gets them later. Neither function throws: a webhook never fails a scan.
// What they log is public (the Actions logs), so no site or error text.
import type { SupabaseClient } from "@supabase/supabase-js";
import { customerFailureText } from "./scanFailure";
import { saveForSure } from "./saveForSure";
import type { ScanReport } from "./scanReport";
import { enqueueWebhookEvent, eventIdFor } from "./webhookQueue";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

/** Findings listed in one findings.new. The rest are counted, and read from the API. */
export const MAX_EVENT_FINDINGS = 50;
const MAX_TEXT = 200;
const MAX_CVES = 10;
/** A queued row holds 64 KB, counted after the database adds its own spacing. */
const MAX_BYTES = 58_000;
const WORST_FIRST = ["critical", "high", "medium", "low", "info"];

/** Cut to length, never through the middle of a character: half of one can't be stored. */
const clip = (text: string, max = MAX_TEXT) => text.slice(0, max).toWellFormed().replace(/\uFFFD$/, "");

const scanLink = (scanId: string | null) => `${SITE_URL}/dashboard/scans${scanId ? `/${encodeURIComponent(scanId)}` : ""}`;

async function queue(supabase: SupabaseClient, ownerId: string, type: "scan.failed" | "findings.new", about: string, data: () => Record<string, unknown>): Promise<void> {
  const failed = () => console.error(`[scan-events] ${type} for ${about} could not be queued`);
  try {
    const id = eventIdFor(`${type}:${about}`);
    const body = { id, event: type, created_at: new Date().toISOString(), data: data() };
    // Nothing sends this again later, so it is worth three tries. The id keeps a repeat from being queued twice.
    await saveForSure(type, async () => {
      const { error } = await enqueueWebhookEvent(supabase, ownerId, { id, type, body });
      return { error: error ? { message: error } : null };
    });
  } catch {
    failed();
  }
}

export async function queueScanFailed(supabase: SupabaseClient, job: { id: string; owner: string; target_url: string; scan_id: string | null; failure_code: string | null }): Promise<void> {
  await queue(supabase, job.owner, "scan.failed", `job ${job.id}`, () => ({
    scan_id: job.scan_id,
    target_url: clip(job.target_url, 2000),
    reason: job.failure_code,
    message: customerFailureText(job.failure_code),
    links: { scan: scanLink(job.scan_id) },
  }));
}

/** `opened`: the check ids this scan opened, or null when the history couldn't be kept, which leaves the comparison with the scan before. */
export async function queueNewFindings(supabase: SupabaseClient, ownerId: string, report: ScanReport, opened: ReadonlySet<string> | null): Promise<void> {
  // On a first scan everything would be new.
  if (!report.compared_to_previous_scan) return;
  const rank = (severity: string) => (WORST_FIRST.includes(severity) ? WORST_FIRST.indexOf(severity) : WORST_FIRST.length);
  const fresh = report.findings.filter((f) => f.status === "new" && !f.triage && (opened === null || (f.check_id !== null && opened.has(f.check_id)))).sort((a, b) => rank(a.severity) - rank(b.severity));
  if (fresh.length === 0) return;
  const listed = fresh.slice(0, MAX_EVENT_FINDINGS).map((f) => ({
    check_id: f.check_id === null ? null : clip(f.check_id),
    severity: f.severity,
    title: clip(f.title),
    cve_ids: (f.cve_ids ?? []).slice(0, MAX_CVES).map((c) => clip(c, 30)),
  }));
  while (Buffer.byteLength(JSON.stringify(listed)) > MAX_BYTES) listed.pop();
  await queue(supabase, ownerId, "findings.new", `scan ${report.scan_id}`, () => ({
    scan_id: report.scan_id,
    target_url: clip(report.target_url, 2000),
    score: report.score,
    new_finding_count: fresh.length,
    findings: listed,
    truncated: fresh.length > listed.length,
    links: { scan: scanLink(report.scan_id) },
  }));
}
