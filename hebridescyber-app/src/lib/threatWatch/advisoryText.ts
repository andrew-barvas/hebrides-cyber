// Plain-English helpers for the public advisory pages, the feed and the daily
// brief (docs/superpowers/specs/2026-12-19-public-threat-advisories-design.md).
// Pure functions: no I/O.
import type { AssetKind } from "./reasons";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

/** The absolute www URL of an advisory page. */
export function advisoryUrl(slug: string): string {
  return `${SITE_URL}/threats/${slug}`;
}

/** The first sentence of curator text, whitespace collapsed, at most `max` characters (cut at a word, with "…"). */
export function firstSentence(text: string, max = 200): string {
  const flat = text.replace(/\s+/g, " ").trim();
  const end = flat.search(/[.!?](\s|$)/);
  const sentence = end === -1 ? flat : flat.slice(0, end + 1);
  if (sentence.length <= max) return sentence;
  const cut = sentence.slice(0, max - 1);
  const lastSpace = cut.lastIndexOf(" ");
  return `${(lastSpace > 0 ? cut.slice(0, lastSpace) : cut).trimEnd()}…`;
}

/** EPSS in plain words: high from the 95th percentile, elevated from the 80th, otherwise low. Null without a percentile. */
export function epssWording(epss: number | null, percentile: number | null): string | null {
  if (epss === null || percentile === null) return null;
  const top = Math.max(1, Math.round((1 - percentile) * 100));
  if (percentile >= 0.95) return `Exploitation in the next 30 days: high (top ${top}% of CVEs)`;
  if (percentile >= 0.8) return `Exploitation in the next 30 days: elevated (top ${top}% of CVEs)`;
  return "Exploitation in the next 30 days: low";
}

/** What Threat Watch can check for a threat, in words; null when it can't check it automatically. */
export function checksPhrase(checks: AssetKind[]): string | null {
  const has = new Set(checks);
  const phrases: string[] = [];
  if (has.has("web_host") && has.has("service")) phrases.push("websites and internet-facing services");
  else if (has.has("web_host")) phrases.push("websites");
  else if (has.has("service")) phrases.push("internet-facing services");
  if (has.has("device")) phrases.push("devices");
  if (has.has("kit_item")) phrases.push("declared office kit");
  if (phrases.length === 0) return null;
  if (phrases.length === 1) return phrases[0];
  return `${phrases.slice(0, -1).join(", ")} and ${phrases[phrases.length - 1]}`;
}

/** A moment as "9 Dec 2026, 14:05", in UK time. */
export function advisoryDateTime(iso: string): string {
  return new Date(iso).toLocaleString("en-GB", { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", timeZone: "Europe/London" });
}

/** A date as "9 Dec 2026", in UTC. */
export function advisoryDate(iso: string): string {
  return new Date(iso.length === 10 ? `${iso}T00:00:00Z` : iso).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric", timeZone: "UTC" });
}
