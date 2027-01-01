// Words shared by the Pulse panel and its one-page PDF. Free of server imports.
import type { AssetKind } from "./assetRegister/keys";
import type { PulseAssets, PulseSection } from "./pulse";
import type { PulseTrend } from "./pulseHistory";

export const SECTION_WORDS: Record<PulseSection, string> = {
  sites: "monitored sites",
  findings: "open findings",
  deadlines: "fix deadlines",
  certificates: "certificates",
  uptime: "uptime",
  threats: "tracked threats",
  tests: "penetration tests",
  change: "what changed",
  cameBack: "whether any fixed findings came back",
  timeToFix: "time to fix",
  assets: "the asset list",
};

const KIND_WORDS: Record<AssetKind, string> = { web_host: "Websites and hostnames", service: "Services", device: "Devices", kit_item: "Office kit" };

/** One line a kind; together they are everything in the asset list. Kit is matched against known flaws but never looked for, so it has no "seen". */
export const coverageLines = (a: PulseAssets): string[] => a.byKind.map((k) => `${KIND_WORDS[k.kind]}: ${k.seenRecently === null ? `${k.known}, listed, not looked for` : `${k.seenRecently} of ${k.known} seen recently`}`);

export const SHARED_NOTE = "Uptime, penetration tests and the device list are shown only to the account's owner.";

export const dayWords = (days: number) => (days < 1 ? "Under a day" : Math.round(days) === 1 ? "1 day" : `${Math.round(days)} days`);

/** "Looked fixed", because all we know is that a scan stopped seeing it. */
export const cameBackWords = (n: number, days: number) => `${n} finding${n === 1 ? "" : "s"} that looked fixed ${n === 1 ? "has" : "have"} come back in the last ${days} days`;

/** Open findings then and now. Says fewer or more, never better or worse: a new site brings findings with it. */
export function trendWords(open: number, t: PulseTrend): string {
  const on = new Date(t.since).toLocaleDateString("en-GB", { day: "numeric", month: "long", timeZone: "UTC" });
  if (open === t.open) return `The same number of open findings as on ${on} (${t.open}).`;
  return `${Math.abs(open - t.open)} ${open < t.open ? "fewer" : "more"} open findings than on ${on}: ${t.open} then, ${open} now.`;
}
