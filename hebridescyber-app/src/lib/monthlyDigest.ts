// Sends every active subscriber a monthly Security Score digest email — one
// email per subscriber (not per scan), summarising the most recent
// completed scan for each of their monitored targets.
//
// Extracted from the former src/pages/api/send-monthly-digest.ts (see
// docs/ENHANCEMENTS.md E-11): a serial loop over every active subscriber,
// each iteration issuing 3+ Supabase queries plus an outbound email, all
// inside a single HTTP request, is the exact execution-ceiling failure mode
// ("Backend call failure") already hit and fixed twice for daily-blog.yml
// and weekly-newsletter.yml — see src/scripts/generate-daily-blog.ts's
// header. This is that same fix applied a third time: the logic lives here
// as a plain function, run directly against Supabase by
// src/scripts/send-monthly-digest.ts with no HTTP hop, instead of behind an
// API route.
import type { SupabaseClient } from "@supabase/supabase-js";
import { diffFindings } from "./findingsDiff";
import { canDetectFromResults } from "./findingLifecycle";
import type { Finding } from "./scanners";
import { escapeHtml, sendEmail } from "./email";
import { chunk, readAllRows } from "./pagedRead";

type ScanRow = { id: string; target_url: string; created_at: string };
type ResultRow = { id: string; scan_id: string; score: number | null };
/** A scan with its stored result, not yet its findings. */
type ScoredScan = ScanRow & { result: ResultRow };

type TargetSummary = {
  targetUrl: string;
  score: number | null;
  scoreDelta: number | null;
  newCount: number | null;
  fixedCount: number | null;
  scanId: string;
};

export type MonthlyDigestResult = { ok: true; sent: number; skipped: number; errors: string[] };

// How far back a "last month" comparison scan must be from the latest one to
// count as a real month-over-month delta, not just two scans a few days
// apart. Approximates "roughly a month back" without requiring an exact
// prior scan to exist on a fixed schedule.
const MIN_COMPARISON_GAP_MS = 20 * 24 * 60 * 60 * 1000;
// How far back to even fetch scans from — enough slack past the comparison
// gap to reliably find a candidate, without scanning full history.
const LOOKBACK_MS = 45 * 24 * 60 * 60 * 1000;
// Findings are large, so only this many sites' are held at once (two scans each).
const SITES_AT_ONCE = 50;
// Whole stored results are larger still, so fewer are held at once.
const RESULTS_AT_ONCE = 5;

export async function sendMonthlyDigest(supabaseAdmin: SupabaseClient): Promise<MonthlyDigestResult> {
  const activeSubs = await readAllRows<{ id: string; owner: string }>(() => supabaseAdmin.from("subscriptions").select("id, owner").eq("status", "active"));
  if (!activeSubs.ok) throw new Error(activeSubs.error.message);

  let sent = 0;
  let skipped = 0;
  const errors: string[] = [];

  for (const sub of activeSubs.rows) {
    try {
      const outcome = await sendDigestForOwner(supabaseAdmin, sub.owner);
      if (outcome === "sent") sent++;
      else skipped++;
    } catch (err) {
      errors.push(`${sub.owner}: ${(err as Error).message}`);
    }
  }

  return { ok: true, sent, skipped, errors };
}

/** Each scan's stored score, without its findings. Throws on a failed read. */
async function loadResults(supabaseAdmin: SupabaseClient, scans: ScanRow[]): Promise<Map<string, ResultRow>> {
  const byScan = new Map<string, ResultRow>();
  for (const ids of chunk(scans.map((s) => s.id))) {
    const read = await readAllRows<ResultRow>(() => supabaseAdmin.from("scan_results").select("id, scan_id, score").in("scan_id", ids));
    if (!read.ok) throw new Error(read.error.message);
    for (const r of read.rows) byScan.set(r.scan_id, r);
  }
  return byScan;
}

/** The findings of these stored results, by result id. Throws on a failed read. */
async function loadFindings(supabaseAdmin: SupabaseClient, resultIds: string[]): Promise<Map<string, Finding[]>> {
  const byResult = new Map<string, Finding[]>();
  for (const ids of chunk(resultIds)) {
    const read = await readAllRows<{ id: string; findings: unknown }>(() =>
      supabaseAdmin.from("scan_results").select("id, findings:results->findings").in("id", ids)
    );
    if (!read.ok) throw new Error(read.error.message);
    for (const r of read.rows) byResult.set(r.id, Array.isArray(r.findings) ? (r.findings as Finding[]) : []);
  }
  return byResult;
}

type CanDetect = ReturnType<typeof canDetectFromResults>;

/**
 * What each of these stored results' scans could have detected, by result id.
 * Coverage depends on the status of every check, so it needs the whole result;
 * only the small summary is kept. Throws on a failed read.
 */
async function loadCoverage(supabaseAdmin: SupabaseClient, resultIds: string[]): Promise<Map<string, CanDetect>> {
  const byResult = new Map<string, CanDetect>();
  for (const ids of chunk(resultIds, RESULTS_AT_ONCE)) {
    const read = await readAllRows<{ id: string; results: Record<string, unknown> | null }>(() =>
      supabaseAdmin.from("scan_results").select("id, results").in("id", ids)
    );
    if (!read.ok) throw new Error(read.error.message);
    for (const r of read.rows) byResult.set(r.id, canDetectFromResults(r.results));
  }
  return byResult;
}

async function sendDigestForOwner(supabaseAdmin: SupabaseClient, ownerId: string): Promise<"sent" | "skipped"> {
  const targets = await readAllRows<{ id: string; target_url: string }>(() => supabaseAdmin.from("monitored_targets").select("id, target_url").eq("owner", ownerId));
  if (!targets.ok) throw new Error(targets.error.message);
  if (targets.rows.length === 0) return "skipped";

  const { data: userRow, error: userError } = await supabaseAdmin.from("users").select("email").eq("id", ownerId).maybeSingle();
  if (userError) throw new Error(userError.message);
  const toEmail = userRow?.email;
  if (!toEmail) {
    console.error(`[monthlyDigest] no email on file for owner ${ownerId}`);
    return "skipped";
  }

  const since = new Date(Date.now() - LOOKBACK_MS).toISOString();
  const scans = await readAllRows<ScanRow>(() =>
    supabaseAdmin.from("scans").select("id, target_url, created_at").eq("owner", ownerId).eq("status", "completed").gte("created_at", since)
  );
  if (!scans.ok) throw new Error(scans.error.message);

  const targetUrls = new Set(targets.rows.map((t) => t.target_url));
  const monitored = scans.rows.filter((s) => targetUrls.has(s.target_url)).sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
  const results = await loadResults(supabaseAdmin, monitored);
  const rows = monitored.flatMap((s): ScoredScan[] => {
    const result = results.get(s.id);
    return result ? [{ ...s, result }] : [];
  });

  // Group by target — one entry (most recent completed scan) per monitored
  // target this owner has, not one per scan. `rows` is sorted
  // newest-first, so the first row seen per target is its most recent.
  const byTarget = new Map<string, ScoredScan[]>();
  for (const row of rows) {
    const list = byTarget.get(row.target_url) ?? [];
    list.push(row);
    byTarget.set(row.target_url, list);
  }

  const pairs = [...byTarget].map(([targetUrl, scanList]) => {
    const latest = scanList[0];
    const latestTime = new Date(latest.created_at).getTime();
    const comparison = scanList
      .slice(1)
      .find((s) => latestTime - new Date(s.created_at).getTime() >= MIN_COMPARISON_GAP_MS);
    return { targetUrl, latest, comparison };
  });

  const summaries: TargetSummary[] = [];
  for (const part of chunk(pairs, SITES_AT_ONCE)) {
    // Findings are only needed where there is something to compare.
    const findings = await loadFindings(supabaseAdmin, part.flatMap((p) => (p.comparison ? [p.latest.result.id, p.comparison.result.id] : [])));
    const diffOf = (latest: ScoredScan, comparison: ScoredScan, canDetect?: CanDetect) =>
      diffFindings(findings.get(latest.result.id) ?? [], findings.get(comparison.result.id) ?? [], { canDetect });
    // Coverage only matters where a finding is gone: was it fixed, or not looked for?
    const coverage = await loadCoverage(
      supabaseAdmin,
      part.flatMap((p) => (p.comparison && diffOf(p.latest, p.comparison).fixed.length > 0 ? [p.latest.result.id] : []))
    );
    for (const { targetUrl, latest, comparison } of part) {
      let scoreDelta: number | null = null;
      let newCount: number | null = null;
      let fixedCount: number | null = null;
      if (comparison) {
        if (typeof latest.result.score === "number" && typeof comparison.result.score === "number") {
          scoreDelta = latest.result.score - comparison.result.score;
        }
        // No coverage on record (a result deleted meanwhile) can't vouch for a fix.
        const diff = diffOf(latest, comparison, coverage.get(latest.result.id) ?? (() => false));
        newCount = diff.added.length;
        fixedCount = diff.fixed.length;
      }
      summaries.push({ targetUrl, score: latest.result.score, scoreDelta, newCount, fixedCount, scanId: latest.id });
    }
  }

  if (summaries.length === 0) return "skipped"; // nothing completed in the lookback window to report on

  summaries.sort((a, b) => a.targetUrl.localeCompare(b.targetUrl));

  const siteUrl = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  const monthLabel = new Date().toLocaleString("en-GB", { month: "long", year: "numeric" });
  const html = buildDigestHtml(summaries, siteUrl);

  const result = await sendEmail({
    to: toEmail,
    subject: `Your Hebrides Cyber Security Score digest — ${monthLabel}`,
    html,
  });
  if (!result.ok) throw new Error(result.error ?? "send failed");
  return "sent";
}

function buildDigestHtml(summaries: TargetSummary[], siteUrl: string): string {
  const rows = summaries
    .map((s) => {
      const host = hostnameOf(s.targetUrl);
      const deltaText =
        s.scoreDelta === null ? "" : s.scoreDelta === 0 ? " (no change)" : s.scoreDelta > 0 ? ` (+${s.scoreDelta})` : ` (${s.scoreDelta})`;
      const changeText = s.newCount === null ? "no prior scan to compare" : `${s.newCount} new · ${s.fixedCount} fixed`;
      return (
        `<tr>` +
        `<td style="padding:8px 12px;border-bottom:1px solid #e5e7eb;font-size:14px;">${escapeHtml(host)}</td>` +
        `<td style="padding:8px 12px;border-bottom:1px solid #e5e7eb;font-size:14px;">${s.score ?? "—"}/100${escapeHtml(deltaText)}</td>` +
        `<td style="padding:8px 12px;border-bottom:1px solid #e5e7eb;font-size:14px;">${escapeHtml(changeText)}</td>` +
        `<td style="padding:8px 12px;border-bottom:1px solid #e5e7eb;font-size:14px;"><a href="${siteUrl}/dashboard/scans/${s.scanId}">View</a></td>` +
        `</tr>`
      );
    })
    .join("");

  return `
    <div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:600px;margin:0 auto;color:#111827;">
      <h2 style="margin:0 0 8px;font-size:20px;">Your monthly Security Score digest</h2>
      <p style="margin:0 0 16px;color:#4b5563;font-size:14px;line-height:1.5;">
        Here's how your monitored sites are doing.
      </p>
      <table style="width:100%;border-collapse:collapse;margin-bottom:20px;">
        <thead>
          <tr>
            <th style="text-align:left;padding:8px 12px;border-bottom:2px solid #111827;font-size:12px;">Target</th>
            <th style="text-align:left;padding:8px 12px;border-bottom:2px solid #111827;font-size:12px;">Score</th>
            <th style="text-align:left;padding:8px 12px;border-bottom:2px solid #111827;font-size:12px;">Since last month</th>
            <th style="text-align:left;padding:8px 12px;border-bottom:2px solid #111827;font-size:12px;"></th>
          </tr>
        </thead>
        <tbody>${rows}</tbody>
      </table>
      <p style="margin:0 0 24px;">
        <a href="${siteUrl}/dashboard" style="display:inline-block;background:#111827;color:#ffffff;padding:10px 20px;border-radius:6px;text-decoration:none;font-size:14px;">
          Open dashboard
        </a>
      </p>
      <p style="margin:0 0 24px;color:#4b5563;font-size:14px;line-height:1.5;">
        Need something for a director who doesn't sign in? Choose "One-page summary (PDF)" at the top of your dashboard.
      </p>
      <p style="margin:0;color:#9ca3af;font-size:12px;">
        You're receiving this because monthly Security Score emails are
        included with your Hebrides Cyber plan.
      </p>
    </div>
  `;
}

function hostnameOf(targetUrl: string): string {
  try {
    return new URL(targetUrl).hostname;
  } catch {
    return targetUrl;
  }
}
