// "Major threats across your accounts" in the Agency portfolio report
// (docs/THREAT-WATCH.md §18 phase 6; portfolioReport.ts draws the rest).
// Pure, in the tags and classes htmlPdf.ts can draw (portfolioSectionLoad.ts
// reads it). It names no product of ours, because the report is white-label.
import { escapeHtml } from "../email";
import { cellAnswer, COULDNT_CHECK, countText, ON_PRO, overdueText, tallyText, tallyThreat, type Portfolio, type PortfolioMetricsView, type PortfolioScope } from "./portfolioView";
import { durationText } from "./timeline";

/** Null leaves the section out (Threat Watch is off). */
export type PortfolioSection = null | { ok: false } | { ok: true; scope: PortfolioScope; portfolio: Portfolio; metrics: PortfolioMetricsView | null };

const TITLE = "Major threats across your accounts";
const INTRO = "The few major security threats a small business needs to act on, and how each account you look after stands today. Not seen isn't proof it's absent.";
const UNREADABLE = "We couldn't read the threat record for this report. That doesn't mean nothing was found: check the dashboard.";
const CLIENTS_UNREAD = "We couldn't read the list of your clients' accounts, so only your own is shown. That doesn't mean the others are clear.";
const OWN_ONLY = "This report was requested with an API key, so it covers your own account only. Download it from the dashboard to include your clients' accounts.";
const FOOTNOTE = "Counts are assets. Overdue is past the fix deadline and not confirmed fixed. Fix times cover threats open in the last year, and are measured times, not a promise about the next threat.";

export function portfolioSectionHtml(section: PortfolioSection): string {
  const e = escapeHtml;
  if (!section) return "";
  const title = `<h2>${e(TITLE)}</h2>`;
  if (!section.ok) return `${title}<p class="warn">${e(UNREADABLE)}</p>`;
  const { portfolio, metrics, scope } = section;
  const notes = [!portfolio.clientsRead && `<p class="warn">${e(CLIENTS_UNREAD)}</p>`, scope === "own" && `<p class="warn">${e(OWN_ONLY)}</p>`].filter(Boolean).join("");
  if (portfolio.threats.length === 0) return `${title}${notes}<p class="muted">No major threats are listed right now.</p>`;

  const measured = new Map((metrics?.clients ?? []).map((c) => [c.ownerId, c]));
  const head = (columns: string[]) => `<thead><tr>${columns.map((c) => `<th>${e(c)}</th>`).join("")}</tr></thead>`;
  const rows = portfolio.clients
    .map((c) => {
      const m = measured.get(c.ownerId);
      const within = c.access === "none" ? countText(c, () => 0) : m?.state === "plan" ? ON_PRO : !m?.metrics ? COULDNT_CHECK : m.metrics.total === 0 ? "Nothing affected" : `${m.metrics.within14} of ${m.metrics.total}`;
      const cells = [countText(c, (t) => t.exposed), countText(c, (t) => t.possibly), countText(c, (t) => t.couldntCheck + t.checkFailed), overdueText(c), within];
      return `<tr><td><b>${e(c.label)}</b></td>${cells.map((x) => `<td>${e(x)}</td>`).join("")}</tr>`;
    })
    .join("");
  const threats = portfolio.threats
    .map((t) => {
      const names = portfolio.clients.filter((c) => cellAnswer(c, t).answer === "exposed").map((c) => c.label);
      return `<tr><td><b>${e(t.name)}</b><br><span class="muted">${e(t.cves.slice(0, 4).join(", "))}</span></td><td>${e(t.severity)}</td><td>${e(tallyText(t, tallyThreat(t, portfolio.clients)))}${names.length ? `<br><span class="muted">Exposed: ${e(names.join(", "))}</span>` : ""}</td></tr>`;
    })
    .join("");
  const o = metrics?.overall;
  const times = !metrics
    ? `<p class="warn">We couldn't read the fix times for this report.</p>`
    : o && o.total > 0
      ? `<p>${e(`Over the last year: ${o.fixed} of ${o.total} affected assets confirmed fixed, ${o.within14} within 14 days of being found${o.medianTimeToFixMs === null ? "" : `, typically ${durationText(o.medianTimeToFixMs)} after the first alert`}.`)}</p>`
      : "";
  const unread = (metrics?.clients ?? []).filter((c) => c.state === "unread").length;
  const partial = unread > 0 ? `<p class="warn">${e(`We couldn't read the fix times of ${unread} ${unread === 1 ? "account" : "accounts"}, so ${unread === 1 ? "it isn't" : "they aren't"} in the yearly totals.`)}</p>` : "";
  return `${title}<p class="muted">${e(INTRO)}</p>${notes}${times}${partial}
  <table>${head(["Account", "Exposed", "Possibly exposed", "Couldn't check", "Overdue", "Fixed within 14 days"])}<tbody>${rows}</tbody></table>
  <h3>Threat by threat</h3>
  <table>${head(["Threat", "Severity", "Accounts"])}<tbody>${threats}</tbody></table>
  <p class="muted">${e(FOOTNOTE)}</p>`;
}
