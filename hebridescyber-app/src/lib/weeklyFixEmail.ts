// The weekly "one thing to fix" email (IMPROVEMENT-REVIEW-2026-11.md idea,
// next-10 task 4). Each active subscriber who hasn't turned it off gets one
// email a week naming the single most urgent open finding across their sites
// (estatePriority.ts's "fix this first" rank, which already leaves out
// triaged and info findings), why it matters, how to fix it (the finding's
// own remediation, which carries the platform-specific steps from
// platformGuides.ts), a rough effort, and a link to the report where "Check
// it's fixed" reruns just that check. It also says whether last week's
// suggestion has been fixed. No finding worth fixing means no email.
//
// When the site isn't yet rated Strong, it also says how many fixes, starting
// with this one, would lift it to the next rating (scorePlanner.ts), counting
// only open, untriaged findings from that site's latest scan.
//
// Threat Watch (docs/THREAT-WATCH.md §8.2, §8.4) adds two things: major
// threats still open after the second escalation go at the top, and checks
// that have failed for 48 hours are mentioned below. Either is enough to send
// the email when no finding is worth fixing.
import type { SupabaseClient } from "@supabase/supabase-js";
import { escapeHtml, sendEmail } from "./email";
import { buildHostSignals, loadTargetContexts, rankFindings, type PrioritisedFinding } from "./estatePriority";
import { endingDecisions, type EndingDecision } from "./decisionExpiry";
import { loadFindingsView, type HostDetail } from "./findingsView";
import { readAllRows } from "./pagedRead";
import { estimateFixMinutes, getFixDifficulty } from "./scanners/fixDifficulty";
import { nextRatingTarget, planCandidates, planToTarget, ratingLabel } from "./scorePlanner";
import { loadThreatNudge, type NudgeItem, type ThreatNudge } from "./threatWatch/fixReport";

/** A re-run within this window of the last send skips the owner, so the cron or a manual dispatch never sends twice in a week. */
export const RESEND_GUARD_MS = 6 * 24 * 60 * 60 * 1000;
const REMEDIATION_MAX = 1500;

export type LastSuggestion = { host: string; checkId: string; title: string; fixed: boolean } | null;

/** How many fixes, starting with this week's, lift the site to its next rating. */
export type RatingStep = { fixes: number; fromLabel: string; toLabel: string };

export type WeeklyFixInput = {
  /** Null when only Threat Watch has something to say this week. */
  finding: PrioritisedFinding | null;
  remediation: string | null;
  openCount: number;
  last: LastSuggestion;
  siteUrl: string;
  ratingStep?: RatingStep | null;
  threats?: ThreatNudge | null;
  /** Accepted findings that go back in the open list soon. */
  ending?: EndingDecision[];
  now?: Date;
};

/** Pure: the most urgent finding worth a weekly nudge, or null. */
export function pickWeeklyFix(ranked: readonly PrioritisedFinding[]): PrioritisedFinding | null {
  return ranked.find((f) => f.triage === null && f.severity !== "info") ?? null;
}

/** Pure: the finding's stored remediation from the latest scan of its site. */
export function remediationFor(detailByHost: ReadonlyMap<string, HostDetail>, host: string, checkId: string): string | null {
  const f = detailByHost.get(host)?.findings.find((x) => x.checkId === checkId) as { remediation?: unknown } | undefined;
  return typeof f?.remediation === "string" && f.remediation.trim() ? f.remediation.trim() : null;
}

/**
 * Pure. The rating step for this week's finding's site, or null when the site
 * has no stored score, is already Strong, or can't reach the next rating from
 * its open, untriaged findings. `openCheckIds` is the site's open, untriaged
 * checkIds (from the ranked rows), so fixed and triaged findings never appear.
 */
export function ratingStepFor(detail: HostDetail | undefined, openCheckIds: ReadonlySet<string>, checkId: string): RatingStep | null {
  if (!detail || typeof detail.score !== "number") return null;
  const target = nextRatingTarget(detail.score);
  if (!target) return null;
  const candidates = planCandidates(detail.findings.filter((f) => f.checkId && openCheckIds.has(f.checkId)));
  if (!candidates.some((c) => c.checkId === checkId)) return null;
  const plan = planToTarget(detail.score, candidates, target.minScore, { include: [checkId] });
  if (!plan.reachable || plan.fixes.length === 0) return null;
  return { fixes: plan.fixes.length, fromLabel: ratingLabel(detail.score), toLabel: target.label };
}

/** Minimal Markdown (bold, line breaks) to safe HTML; everything else is escaped. */
function markdownish(text: string): string {
  const cut = text.length > REMEDIATION_MAX ? `${text.slice(0, REMEDIATION_MAX).replace(/\s+\S*$/, "")}…` : text;
  return escapeHtml(cut)
    .replace(/\*\*(.+?)\*\*/g, "<b>$1</b>")
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\r?\n/g, "<br>");
}

function effortLabel(checkId: string): string | null {
  const difficulty = getFixDifficulty(checkId);
  if (!difficulty) return null;
  const minutes = estimateFixMinutes(difficulty);
  return minutes < 60 ? `about ${minutes} minutes` : `about ${Math.round(minutes / 60)} hour${minutes >= 120 ? "s" : ""}`;
}

const systems = (n: number) => `${n} of your systems`;
const daysSince = (iso: string, now: Date) => {
  const days = Math.max(1, Math.floor((now.getTime() - Date.parse(iso)) / (24 * 60 * 60 * 1000)));
  return `${days} day${days === 1 ? "" : "s"}`;
};

/** Pure. The two Threat Watch blocks, either of which may be empty. */
function threatBlocks(threats: ThreatNudge | null | undefined, siteUrl: string, now: Date): { top: string; bottom: string } {
  if (!threats) return { top: "", bottom: "" };
  const list = (items: NudgeItem[], text: (i: NudgeItem) => string) =>
    `<ul style="margin:0;padding-left:20px;font-size:14px;line-height:1.5;">${items
      .map((i) => `<li><a href="${siteUrl}/dashboard/threats/${encodeURIComponent(i.slug)}" style="color:#0b3d5b;"><b>${escapeHtml(i.name)}</b></a>: ${escapeHtml(text(i))}</li>`)
      .join("")}</ul>`;
  const top = threats.stillOpen.length
    ? `<div style="margin:0 0 20px;padding:12px;border:1px solid #b91c1c;border-radius:8px;">
      <h3 style="margin:0 0 6px;font-size:16px;color:#b91c1c;">Major threat${threats.stillOpen.length === 1 ? "" : "s"} still open</h3>
      <p style="margin:0 0 8px;font-size:14px;line-height:1.5;">Nobody has marked the fix as started. Do this before anything else in this email.</p>
      ${list(threats.stillOpen, (i) => `still open on ${systems(i.assets)}, ${daysSince(i.since, now)} after we first alerted you.`)}</div>`
    : "";
  const bottom = threats.uncheckable.length
    ? `<h3 style="margin:16px 0 6px;font-size:14px;">Threat Watch couldn't check everything</h3>
      ${list(threats.uncheckable, (i) => `we haven't been able to check ${systems(i.assets)} for ${daysSince(i.since, now)}. We can't say whether ${i.assets === 1 ? "it's" : "they're"} affected.`)}`
    : "";
  return { top, bottom };
}

const ENDING_SHOWN = 5;
/** Pure. Decisions whose end date is near, or nothing. */
function endingBlock(ending: EndingDecision[], siteUrl: string): string {
  if (ending.length === 0) return "";
  const day = (iso: string) => new Date(`${iso}T12:00:00Z`).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
  const more = ending.length - ENDING_SHOWN;
  return `<h3 style="margin:16px 0 6px;font-size:14px;">Decisions that end soon</h3>
      <p style="margin:0 0 8px;font-size:14px;line-height:1.5;">You accepted these until a date. After it they go back in your open list, unless you <a href="${siteUrl}/dashboard/findings" style="color:#0b3d5b;">decide again</a>.</p>
      <ul style="margin:0;padding-left:20px;font-size:14px;line-height:1.5;">${ending
        .slice(0, ENDING_SHOWN)
        .map((d) => `<li><b>${escapeHtml(d.title)}</b> on ${escapeHtml(d.host)}: ends ${day(d.endsOn)}</li>`)
        .join("")}${more > 0 ? `<li>And ${more} more.</li>` : ""}</ul>`;
}

/** Pure. */
export function buildWeeklyFixEmail(input: WeeklyFixInput): { subject: string; html: string } {
  const blocks = threatBlocks(input.threats, input.siteUrl, input.now ?? new Date());
  const footer = `<p style="margin:24px 0 0;color:#6b7280;font-size:12px;line-height:1.5;">You get this weekly as part of your Hebrides Cyber plan. Turn it off under Integrations → Notification preferences: ${input.siteUrl}/dashboard/integrations</p>`;
  const wrap = (html: string) => `
    <div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:600px;margin:0 auto;color:#111827;">
      ${html}
      ${footer}
    </div>`;
  const ending = input.ending ?? [];
  const endingHtml = endingBlock(ending, input.siteUrl);
  const stillOpen = input.threats?.stillOpen ?? [];
  const urgentSubject = stillOpen.length ? `Still open: ${stillOpen[0].name}${stillOpen.length > 1 ? ` and ${stillOpen.length - 1} more` : ""}` : null;
  if (!input.finding) {
    if (ending.length > 0 && !blocks.top && !blocks.bottom) {
      return { subject: `${ending.length} decision${ending.length === 1 ? "" : "s"} about a finding end${ending.length === 1 ? "s" : ""} soon`, html: wrap(endingHtml) };
    }
    return {
      subject: (urgentSubject ?? "Threat Watch couldn't check some of your systems").slice(0, 150),
      html: wrap(`<h2 style="margin:0 0 16px;font-size:20px;">Threat Watch this week</h2>${blocks.top}${blocks.bottom}${endingHtml}`),
    };
  }
  const finding = input.finding;
  const { remediation, openCount, last, siteUrl, ratingStep } = input;
  const e = escapeHtml;
  const effort = effortLabel(finding.checkId);
  const reportUrl = finding.scanId ? `${siteUrl}/dashboard/scans/${finding.scanId}` : `${siteUrl}/dashboard/findings?sort=priority`;
  const p = (html: string) => `<p style="margin:0 0 12px;font-size:14px;line-height:1.5;">${html}</p>`;

  const progress = last
    ? last.fixed
      ? p(`<b>Last week's is fixed:</b> ${e(last.title)}. Nice work.`)
      : last.checkId === finding.checkId && last.host === finding.host
        ? p("This is still last week's suggestion. It's the most important one to get done.")
        : ""
    : "";
  const step = ratingStep
    ? p(
        ratingStep.fixes === 1
          ? `<b>Fixing this one</b> should take ${e(finding.host)} from ${e(ratingStep.fromLabel)} to ${e(ratingStep.toLabel)}.`
          : `<b>Fixing this and ${ratingStep.fixes - 1} more</b> should take ${e(finding.host)} from ${e(ratingStep.fromLabel)} to ${e(ratingStep.toLabel)}. The report's planner shows which.`
      )
    : "";
  const remaining = openCount > 1 ? p(`<span style="color:#4b5563">${openCount - 1} other open issue${openCount - 1 === 1 ? "" : "s"} can wait until this one's done.</span>`) : "";

  const html = wrap(`${blocks.top}
      <h2 style="margin:0 0 4px;font-size:20px;">One thing to fix this week</h2>
      <p style="margin:0 0 16px;color:#4b5563;font-size:14px;">${e(finding.host)}${effort ? ` · ${e(effort)}` : ""}</p>
      ${progress}
      <h3 style="margin:0 0 8px;font-size:16px;">${e(finding.title)}</h3>
      ${p(`<b>Why this one:</b> ${e(finding.priority.reason)}`)}
      ${finding.detail ? p(e(finding.detail)) : ""}
      ${remediation ? `<div style="margin:0 0 16px;padding:12px;border:1px solid #e5e7eb;border-radius:8px;font-size:14px;line-height:1.5;"><b>How to fix it</b><br>${markdownish(remediation)}</div>` : ""}
      ${step}
      <p style="margin:0 0 16px;"><a href="${reportUrl}" style="display:inline-block;background:#0b3d5b;color:#ffffff;text-decoration:none;padding:10px 16px;border-radius:6px;font-size:14px;">Open the report and check it's fixed</a></p>
      ${remaining}
      ${blocks.bottom}
      ${endingHtml}`);
  return { subject: (urgentSubject ?? `One thing to fix this week: ${finding.title}`).slice(0, 150), html };
}

type SubRow = { id: string; owner: string; notify_weekly_fix: boolean | null; weekly_fix_sent_at: string | null; weekly_fix_host: string | null; weekly_fix_check_id: string | null; weekly_fix_title: string | null };

export type WeeklyFixResult = { sent: number; skipped: number; errors: string[] };

export async function sendWeeklyFixEmails(supabaseAdmin: SupabaseClient, opts: { now?: Date; siteUrl?: string } = {}): Promise<WeeklyFixResult> {
  const now = opts.now ?? new Date();
  const siteUrl = opts.siteUrl ?? process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
  const subs = await readAllRows<SubRow>(() =>
    supabaseAdmin
      .from("subscriptions")
      .select("id, owner, notify_weekly_fix, weekly_fix_sent_at, weekly_fix_host, weekly_fix_check_id, weekly_fix_title")
      .eq("status", "active")
  );
  if (!subs.ok) throw new Error(subs.error.message);

  const result: WeeklyFixResult = { sent: 0, skipped: 0, errors: [] };
  for (const sub of subs.rows) {
    try {
      const outcome = await sendForOwner(supabaseAdmin, sub, now, siteUrl, (problem) => result.errors.push(`${sub.owner}: ${problem}`));
      if (outcome === "sent") result.sent++;
      else result.skipped++;
    } catch (err) {
      result.errors.push(`${sub.owner}: ${(err as Error).message}`);
    }
  }
  return result;
}

async function sendForOwner(supabaseAdmin: SupabaseClient, sub: SubRow, now: Date, siteUrl: string, report: (problem: string) => void): Promise<"sent" | "skipped"> {
  if (sub.notify_weekly_fix === false) return "skipped";
  if (sub.weekly_fix_sent_at && now.getTime() - Date.parse(sub.weekly_fix_sent_at) < RESEND_GUARD_MS) return "skipped";

  const [view, targets] = await Promise.all([loadFindingsView(supabaseAdmin, sub.owner, now), loadTargetContexts(supabaseAdmin, sub.owner)]);
  if (!view.ok) throw new Error(view.error);
  const ranked = rankFindings(view.data.rows, targets.contexts, buildHostSignals(view.data.detailByHost));
  const finding = pickWeeklyFix(ranked);
  // A Threat Watch read that failed fails the run, but doesn't cost the customer this week's fix.
  const loaded = await loadThreatNudge(supabaseAdmin, sub.owner, now);
  if (!loaded.ok) report(`Threat Watch items left out: ${loaded.error}`);
  const threats = loaded.ok ? loaded.nudge : null;
  const threatItems = threats ? threats.stillOpen.length + threats.uncheckable.length : 0;
  const ending = endingDecisions(view.data.rows, now);
  if (!finding && threatItems === 0 && ending.length === 0) return "skipped";

  let last: LastSuggestion = null;
  if (sub.weekly_fix_host && sub.weekly_fix_check_id) {
    const stillOpen = view.data.rows.some((r) => r.host === sub.weekly_fix_host && r.checkId === sub.weekly_fix_check_id);
    last = { host: sub.weekly_fix_host, checkId: sub.weekly_fix_check_id, title: sub.weekly_fix_title ?? sub.weekly_fix_check_id, fixed: !stillOpen };
  }

  const { data: user, error: userError } = await supabaseAdmin.from("users").select("email").eq("id", sub.owner).maybeSingle();
  if (userError) throw new Error(userError.message);
  const to = (user as { email?: string } | null)?.email;
  if (!to) return "skipped";

  const openOnHost = new Set(ranked.filter((r) => r.host === finding?.host && r.triage === null).map((r) => r.checkId));
  const email = buildWeeklyFixEmail({
    finding,
    remediation: finding && remediationFor(view.data.detailByHost, finding.host, finding.checkId),
    openCount: ranked.length,
    last,
    siteUrl,
    ratingStep: finding && ratingStepFor(view.data.detailByHost.get(finding.host), openOnHost, finding.checkId),
    threats,
    ending,
    now,
  });
  const sent = await sendEmail({ to, subject: email.subject, html: email.html });
  if (!sent.ok) throw new Error(sent.error ?? "send failed");

  await supabaseAdmin
    .from("subscriptions")
    .update({ weekly_fix_sent_at: now.toISOString(), weekly_fix_host: finding?.host ?? null, weekly_fix_check_id: finding?.checkId ?? null, weekly_fix_title: finding?.title ?? null })
    .eq("owner", sub.owner);
  return "sent";
}
