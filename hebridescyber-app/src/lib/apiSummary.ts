// The Overview's figures for GET /api/v1/summary (docs/PULSE.md): the same
// counts as the screen, in the API's own words. Built field by field, so
// nothing reaches an API key because a screen needed it: no hostname, finding
// title or link to the dashboard is sent.
import type { Pulse, PulseSection } from "./pulse";
import type { PulseTrend } from "./pulseHistory";

export const SUMMARY_SECTIONS = ["sites", "findings", "deadlines", "certificates", "uptime", "threats", "tests", "change", "time_to_fix", "assets", "trend"] as const;
// cameBack is on the screen and the PDF only, so the API never names it.
const sectionName = (s: Exclude<PulseSection, "cameBack">) => (s === "timeToFix" ? "time_to_fix" : s);

/** `trend` is "error" when it couldn't be read, null when there isn't a week of it yet. */
export function apiSummary(p: Pulse, trend: PulseTrend | null | "error") {
  return {
    generated_at: p.generatedAt,
    sites: p.sites && { monitored: p.sites.monitored, checked_recently: p.sites.checkedRecently, not_checked: p.sites.notChecked, found_not_monitored: p.sites.foundNotMonitored },
    findings: p.findings && {
      open: p.findings.open,
      critical: p.findings.critical,
      high: p.findings.high,
      info: p.findings.info,
      known_exploited: p.findings.knownExploited,
      overdue: p.findings.overdue,
      in_progress: p.findings.inProgress,
      accepted: p.findings.accepted,
      set_aside: p.findings.setAside,
      complete: p.findings.complete,
    },
    certificates: p.certificates && { expired: p.certificates.expired, expiring_soon: p.certificates.expiringSoon, not_known: p.certificates.unknown },
    uptime: p.uptime && { down: p.uptime.down, monitored: p.uptime.monitored, not_known: p.uptime.notKnown },
    threats: p.threats && { exposed: p.threats.exposed, unsettled: p.threats.unsettled },
    tests: p.tests && { active: p.tests.active },
    change: p.change && { since: p.change.since, found: p.change.found, fixed: p.change.fixed },
    time_to_fix: p.timeToFix && { days: p.timeToFix.days, cases: p.timeToFix.cases, median_days: p.timeToFix.medianDays },
    assets: p.assets && { known: p.assets.known, by_kind: p.assets.byKind.map((k) => ({ kind: k.kind, known: k.known, seen_recently: k.seenRecently })) },
    trend: trend === "error" ? null : trend && { since: trend.since, open: trend.open, critical: trend.critical },
    attention: p.attention.map((a) => ({ key: a.key, count: a.count, text: a.text })),
    could_not_check: [...p.couldNotCheck.flatMap((s) => (s === "cameBack" ? [] : [sectionName(s)])), ...(trend === "error" ? ["trend" as const] : [])],
  };
}
