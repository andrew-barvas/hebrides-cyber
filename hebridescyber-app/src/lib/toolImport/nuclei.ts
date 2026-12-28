// Nuclei's results, one to a line (-jsonl) or as a list (-json-export). Field
// names from ResultEvent in its own source (pkg/output/output.go). Never read:
// request, response, curl-command, interaction, extracted-results, meta,
// analyzer_details and template-encoded. They hold raw traffic and what was sent.
import type { FindingSeverity } from "../findingsView";
import type { ToolEntry } from "./read";
import { checkCount, dig, hostIn, isNode, oneLine, own, stableKey, text, webPlace, wordsOnly, type Read } from "./shared";

const SEVERITY = new Map<string, FindingSeverity>([["info", "info"], ["low", "low"], ["medium", "medium"], ["high", "high"], ["critical", "critical"]]);

/** Undefined for a check that ran and didn't match. */
function entryOf(r: unknown): ToolEntry | null | undefined {
  if (own(r, "matcher-status") === false) return undefined;
  const id = text(own(r, "template-id"));
  const name = oneLine(text(dig(r, "info", "name")));
  const severity = SEVERITY.get(text(dig(r, "info", "severity")).toLowerCase());
  if (!id || !name || !severity) return null;
  // One template can check for several things, and names which one it found.
  const matcher = text(own(r, "matcher-name")).slice(0, 100);
  const matched = text(own(r, "matched-at"));
  const inFile = own(r, "type") === "file";
  // Where it matched, not where it was pointed: a redirect can lead to somebody else's system.
  const host = inFile ? "" : [matched, text(own(r, "host")), text(own(r, "url"))].map(hostIn).find(Boolean);
  // For a DNS check the address is the server that answered.
  const address = inFile || own(r, "type") === "dns" ? "" : hostIn(text(own(r, "ip")));
  const place = inFile ? matched.slice(0, 500) : webPlace(matched);
  const parameter = text(own(r, "fuzzing_parameter"));
  return {
    hosts: [...new Set([host, address])].filter((h): h is string => Boolean(h)),
    key: stableKey(matcher ? `${id}.${matcher}` : id),
    title: matcher ? `${name} (${matcher})` : name,
    severity,
    cvss: text(dig(r, "info", "classification", "cvss-metrics")),
    about: wordsOnly([text(dig(r, "info", "description")), text(dig(r, "info", "impact"))].filter(Boolean).join("\n")),
    fix: wordsOnly(text(dig(r, "info", "remediation"))),
    places: place ? [/^[\w.[\]-]{1,40}$/.test(parameter) ? `${place} (${parameter})` : place] : [],
    output: "",
  };
}

export const isNuclei = (r: unknown): boolean => typeof own(r, "template-id") === "string";

export function readNuclei(results: readonly unknown[]): Read {
  checkCount(results.length);
  const read = results.map(entryOf);
  const missed = read.filter((e) => e === undefined).length;
  return { entries: read.filter((e) => e !== undefined), notes: missed ? [`${missed} left out: the template didn't match.`] : [] };
}

/** Every line on its own, or null when none of them is a Nuclei result. One that can't be read stays, to be counted. */
export function nucleiLines(file: string): unknown[] | null {
  const lines: unknown[] = [];
  for (let start = 0; start < file.length; ) {
    const next = file.indexOf("\n", start);
    const end = next === -1 ? file.length : next;
    const line = file.slice(start, end).trim();
    start = end + 1;
    if (!line) continue;
    checkCount(lines.length + 1);
    try {
      const parsed: unknown = JSON.parse(line);
      lines.push(isNode(parsed) ? parsed : null);
    } catch {
      lines.push(null);
    }
    // A damaged file of another kind shouldn't be tried to its end.
    if (lines.length === 100 && !lines.some(isNuclei)) return null;
  }
  return lines.some(isNuclei) ? lines : null;
}
