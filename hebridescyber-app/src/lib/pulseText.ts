// Words shared by the Pulse panel and its one-page PDF. Free of server imports.
import type { PulseSection } from "./pulse";
import type { PulseTrend } from "./pulseHistory";

export const SECTION_WORDS: Record<PulseSection, string> = {
  sites: "your sites",
  findings: "open findings",
  deadlines: "fix deadlines",
  certificates: "certificates",
  uptime: "uptime",
  threats: "tracked threats",
  tests: "penetration tests",
  change: "what changed",
  timeToFix: "time to fix",
  assets: "your asset list",
};

export const dayWords = (days: number) => (days < 1 ? "Under a day" : Math.round(days) === 1 ? "1 day" : `${Math.round(days)} days`);

/** Open findings then and now. Says fewer or more, never better or worse: a new site brings findings with it. */
export function trendWords(open: number, t: PulseTrend): string {
  const on = new Date(t.since).toLocaleDateString("en-GB", { day: "numeric", month: "long", timeZone: "UTC" });
  if (open === t.open) return `The same number of open findings as on ${on} (${t.open}).`;
  return `${Math.abs(open - t.open)} ${open < t.open ? "fewer" : "more"} open findings than on ${on}: ${t.open} then, ${open} now.`;
}
