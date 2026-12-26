// Webhook events about scans, beyond scan.completed (docs/API.md, Webhooks):
//
//   scan.failed   a scan has failed for good, after any retries. Sent once per
//                 scan, whatever the owner's email switch says.
//   findings.new  a finished scan found something the one before it didn't.
//                 One event per scan, listing what's new and not triaged.
//
// Both go through the delivery queue (webhookQueue.ts), so a receiver that is
// down gets them later. Neither function throws: a webhook never fails a scan.
// What they log is public (the Actions logs), so no site or error text.
import type { SupabaseClient } from "@supabase/supabase-js";
import { customerFailureText } from "./scanFailure";
import type { ScanReport } from "./scanReport";
import { enqueueWebhookEvent, eventIdFor } from "./webhookQueue";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

/** Findings listed in one findings.new. The rest are counted, and read from the API. */
export const MAX_EVENT_FINDINGS = 50;
// A queued row holds 64 KB; 50 findings at these lengths stay well inside it.
const MAX_TEXT = 200;
const MAX_CVES = 10;
const WORST_FIRST = ["critical", "high", "medium", "low", "info"];

const scanLink = (scanId: string | null) => `${SITE_URL}/dashboard/scans${scanId ? `/${encodeURIComponent(scanId)}` : ""}`;

async function queue(supabase: SupabaseClient, ownerId: string, type: "scan.failed" | "findings.new", about: string, data: () => Record<string, unknown>): Promise<void> {
  const failed = () => console.error(`[scan-events] ${type} for ${about} could not be queued`);
  try {
    const id = eventIdFor(`${type}:${about}`);
    const { error } = await enqueueWebhookEvent(supabase, ownerId, { id, type, body: { id, event: type, created_at: new Date().toISOString(), data: data() } });
    if (error) failed();
  } catch {
    failed();
  }
}

export async function queueScanFailed(supabase: SupabaseClient, job: { id: string; owner: string; target_url: string; scan_id: string | null; failure_code: string | null }): Promise<void> {
  await queue(supabase, job.owner, "scan.failed", `job ${job.id}`, () => ({
    scan_id: job.scan_id,
    target_url: job.target_url,
    reason: job.failure_code,
    message: customerFailureText(job.failure_code),
    links: { scan: scanLink(job.scan_id) },
  }));
}

export async function queueNewFindings(supabase: SupabaseClient, ownerId: string, report: ScanReport): Promise<void> {
  // On a first scan everything would be new.
  if (!report.compared_to_previous_scan) return;
  const rank = (severity: string) => (WORST_FIRST.includes(severity) ? WORST_FIRST.indexOf(severity) : WORST_FIRST.length);
  const fresh = report.findings.filter((f) => f.status === "new" && !f.triage).sort((a, b) => rank(a.severity) - rank(b.severity));
  if (fresh.length === 0) return;
  await queue(supabase, ownerId, "findings.new", `scan ${report.scan_id}`, () => ({
    scan_id: report.scan_id,
    target_url: report.target_url,
    score: report.score,
    new_finding_count: fresh.length,
    findings: fresh.slice(0, MAX_EVENT_FINDINGS).map((f) => ({
      check_id: f.check_id?.slice(0, MAX_TEXT) ?? null,
      severity: f.severity,
      title: f.title.slice(0, MAX_TEXT),
      cve_ids: (f.cve_ids ?? []).slice(0, MAX_CVES),
    })),
    truncated: fresh.length > MAX_EVENT_FINDINGS,
    links: { scan: scanLink(report.scan_id) },
  }));
}
