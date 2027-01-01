// Pulse on one page, for a director who never signs in (docs/PULSE.md). The
// same figures as the panel, over 30 days instead of 7, and nothing new worked
// out here. What we couldn't read is said, never left to look like zero.
import { escapeHtml as e } from "./email";
import { REPORT_MUTED, REPORT_TEXT } from "./executiveReport";
import { CERT_EXPIRING_DAYS, RECENT_CHECK_DAYS, type Pulse } from "./pulse";
import type { PulseTrend } from "./pulseHistory";
import { SECTION_WORDS, SHARED_NOTE, cameBackWords, coverageLines, dayWords, trendWords } from "./pulseText";

export const SUMMARY_CHANGE_DAYS = 30;
const TOP = 3;

export type PulseSummaryInput = { pulse: Pulse; trend: PulseTrend | null; company: string | null };

/** `name` is for another account's copy, so it can't be mistaken for your own. */
export const summaryFileName = (generatedAt: string, name?: string) =>
  `security-summary-${name ? `${name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 60)}-` : ""}${new Date(generatedAt).toLocaleDateString("en-CA", { timeZone: "Europe/London" })}.pdf`;

export function renderPulseSummaryHtml({ pulse: p, trend, company }: PulseSummaryInput): string {
  const on = new Date(p.generatedAt).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "Europe/London" });
  const f = p.findings;
  const least = f && !f.complete ? "at least " : "";
  const c = p.certificates;
  const noCerts = c && p.sites && p.sites.monitored > 0 && c.unknown >= p.sites.monitored;
  const u = p.uptime;

  const rows: Array<[string, string] | null> = [
    p.sites && ["Sites monitored", `${p.sites.monitored}, of which ${p.sites.checkedRecently} scanned in the last ${RECENT_CHECK_DAYS} days`],
    p.assets && p.assets.known > 0 ? ["Asset list", coverageLines(p.assets).join(". ")] : null,
    f && ["Open findings", `${least}${f.open}: ${f.critical} critical, ${f.high} high, ${Math.max(0, f.open - f.critical - f.high - f.info)} lower${f.info > 0 ? `, ${f.info} for information only` : ""}`],
    f && f.overdue !== null ? ["Past their fix deadline", `${least}${f.overdue}`] : null,
    f && ["Accepted rather than fixed", `${least}${f.accepted}`],
    f && f.setAside > 0 ? ["Snoozed or dismissed", `${least}${f.setAside}`] : null,
    p.timeToFix && ["Time to fix", p.timeToFix.medianDays === null ? `nothing fixed in the last ${p.timeToFix.days} days` : `${dayWords(p.timeToFix.medianDays).toLowerCase()}, the middle of ${p.timeToFix.cases} in the last ${p.timeToFix.days} days`],
    c && ["Certificates", noCerts ? "not known for any site" : `${c.expired} expired, ${c.expiringSoon} to renew within ${CERT_EXPIRING_DAYS} days${c.unknown > 0 ? `, ${c.unknown} not known` : ""}`],
    p.threats && ["Tracked threats", `${p.threats.exposed} confirmed ${p.threats.exposed === 1 ? "exposure" : "exposures"} still to fix${p.threats.unsettled > 0 ? `, ${p.threats.unsettled} more possible, accepted or not yet checked` : ""}`],
    u && ["Sites down now", u.notKnown === u.monitored ? "not known" : `${u.down} of ${u.monitored} watched${u.notKnown > 0 ? `, ${u.notKnown} not known` : ""}`],
    p.tests && ["Penetration tests", `${p.tests.active} authorised or under way`],
  ];

  const whole = !p.shared && p.couldNotCheck.length === 0 && f?.complete === true && (c?.unknown ?? 0) === 0 && (u?.notKnown ?? 0) === 0 && (p.threats?.unsettled ?? 0) === 0;
  const first = p.attention.slice(0, TOP);
  const more = p.attention.length - first.length;
  const changed = [
    p.change && `In the last ${SUMMARY_CHANGE_DAYS} days, ${p.change.found} found and ${p.change.fixed} fixed, not counting those for information only.`,
    p.cameBack && p.cameBack.count > 0 ? `${cameBackWords(p.cameBack.count, SUMMARY_CHANGE_DAYS)} and ${p.cameBack.count === 1 ? "is" : "are"} still open.` : null,
    trend && f?.complete ? trendWords(f.open, trend) : null,
  ].filter(Boolean);
  const missing = [
    p.couldNotCheck.length > 0 && `We couldn't read these when this was made: ${p.couldNotCheck.map((s) => SECTION_WORDS[s]).join(", ")}.`,
    least && "Some open findings couldn't be read, so the finding counts are minimums.",
    p.shared && SHARED_NOTE,
  ].filter((m): m is string => Boolean(m));

  return `<!doctype html><html lang="en-GB"><head><meta charset="utf-8" /><title>Security summary</title>
<style>
  body { font-family: Arial, Helvetica, sans-serif; color: ${REPORT_TEXT}; font-size: 12px; line-height: 1.45; }
  h1 { font-size: 22px; margin: 0; color: #0b3d5b; } h2 { font-size: 15px; margin: 18px 0 6px; color: #0b3d5b; border-bottom: 1px solid #d5dde5; padding-bottom: 4px; }
  .head { border-bottom: 3px solid #0b3d5b; padding-bottom: 12px; } .brand { font-weight: bold; color: ${REPORT_MUTED}; margin-bottom: 6px; } .muted { color: ${REPORT_MUTED}; }
  table { width: 100%; border-collapse: collapse; } td { text-align: left; padding: 5px 6px; border-bottom: 1px solid #e4e9ee; vertical-align: top; }
  p { margin: 4px 0 0; } .warn { color: #b45309; font-weight: bold; }
  .foot { margin-top: 20px; border-top: 1px solid #d5dde5; padding-top: 8px; font-size: 10px; color: ${REPORT_MUTED}; }
</style></head>
<body>
  <div class="head">
    <div class="brand">Hebrides Cyber</div>
    <h1>Security summary</h1>
    <div class="muted">${company ? `${e(company)} · ` : ""}${e(on)}</div>
  </div>
  ${missing.map((m) => `<p class="warn">${e(m)}</p>`).join("")}
  <h2>What to do first</h2>
  ${first.length > 0 ? `<ol>${first.map((a) => `<li><b>${a.count}</b> ${e(a.text)}</li>`).join("")}</ol>${more > 0 ? `<p class="muted">And ${more} more on the dashboard.</p>` : ""}` : `<p>${whole ? "Nothing urgent in what we checked." : "Nothing urgent in the parts we could check."}</p>`}
  <h2>Where things stand</h2>
  <table>${rows.filter((r): r is [string, string] => r !== null).map(([k, v]) => `<tr><td><b>${e(k)}</b></td><td>${e(v)}</td></tr>`).join("")}</table>
  ${changed.length > 0 ? `<h2>What changed</h2>${changed.map((t) => `<p>${e(t as string)}</p>`).join("")}` : ""}
  <div class="foot">Made on ${e(on)} from the latest results we hold for each site and system on this account, some of which may be older. The findings come from automated checks. This isn't a penetration test, and a low count doesn't mean nothing is wrong. Being on a flaw attackers are using means they use it somewhere, not that they have used it here.</div>
</body></html>`;
}
