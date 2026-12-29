// A Greenbone (OpenVAS) report saved as XML. Element names from the Greenbone
// Management Protocol's own schema, plus the older layout that keeps the advice
// and the CVSS vector inside <tags> as "name=value|name=value".
import type { FindingSeverity } from "../findingsView";
import { hostIn, oneLine, scoreIn, severityOfScore, stableKey, text, wordsOnly, type Node, type Read } from "./shared";
import type { ToolEntry } from "./read";

/** How read.ts reads the XML: the words of an element, and its children as a list. */
export type XmlTools = { words: (v: unknown) => string; list: (v: unknown) => Node[]; at: (v: unknown, ...path: string[]) => unknown };

const THREAT = new Map<string, FindingSeverity>([["critical", "critical"], ["high", "high"], ["medium", "medium"], ["low", "low"], ["log", "info"], ["debug", "info"]]);
const EMPTY = /^(?:n\/a|notag|)$/i;

function tagsOf(raw: string): Map<string, string> {
  const tags = new Map<string, string>();
  for (const part of raw.split(/\|(?=[a-z_]{1,30}=)/)) {
    const eq = part.indexOf("=");
    const name = part.slice(0, Math.max(0, eq)).trim();
    const value = part.slice(eq + 1).trim();
    if (name && !tags.has(name) && !EMPTY.test(value)) tags.set(name, value);
  }
  return tags;
}

/** The lists of results in the file, or null when it isn't a Greenbone report. */
export function greenboneResults(root: Node, { list, at }: XmlTools): Node[] | null {
  const outer = [...list(root.report), ...list(at(root, "get_reports_response", "report"))];
  const reports = outer.flatMap((r) => [r, ...list(r.report)]).filter((r) => "results" in r);
  return reports.length ? reports.flatMap((r) => list(at(r, "results", "result"))) : null;
}

export function readGreenbone(results: readonly Node[], { words, list, at }: XmlTools): Read {
  let markedWrong = 0;
  let errors = 0;
  let gone = 0;
  const entries: (ToolEntry | null)[] = [];
  for (const r of results) {
    const threat = words(r.threat).toLowerCase();
    const score = scoreIn(words(r.severity));
    // Below zero isn't a score: -1 is a false positive, the rest are the scanner's own trouble.
    if (score === -1 || threat === "false positive") {
      markedWrong++;
      continue;
    }
    if (score < 0 || threat === "error") {
      errors++;
      continue;
    }
    if (words(r.delta).startsWith("gone")) {
      gone++;
      continue;
    }
    const nvt = r.nvt;
    const title = oneLine(text(words(at(nvt, "name")) || words(r.name)));
    const severity = severityOfScore(score) ?? THREAT.get(threat);
    const [hostNode] = list(r.host);
    const hosts = [...new Set([words(hostNode?.hostname), words(hostNode ?? r.host)].map((h) => hostIn(h) || h.toLowerCase()).filter(Boolean))];
    if (!title || !severity || !hosts.length) {
      entries.push(null);
      continue;
    }
    const tags = tagsOf(words(at(nvt, "tags")).slice(0, 40_000));
    const vectors = [...list(at(nvt, "severities", "severity")).map((s) => words(s.value)), tags.get("cvss_base_vector") ?? ""].filter(Boolean);
    const port = words(r.port);
    entries.push({
      hosts,
      key: stableKey(words(at(nvt, "@oid")) || title),
      title,
      severity,
      cvss: vectors.find((v) => /^CVSS:3/i.test(v)) ?? vectors.find((v) => /^CVSS:4/i.test(v)) ?? vectors[0] ?? "",
      about: wordsOnly(["summary", "insight", "impact"].map((k) => tags.get(k) ?? "").filter(Boolean).join("\n")),
      fix: wordsOnly(words(at(nvt, "solution")) || (tags.get("solution") ?? "")),
      places: [!port.startsWith("general/") && port, words(r.path)].filter((p): p is string => Boolean(p)),
      output: wordsOnly(words(r.description)),
    });
  }
  return {
    entries,
    markedWrong,
    notes: [errors && `${errors} left out: errors from the scanner itself, not findings.`, gone && `${gone} left out: the report says they are no longer there.`].filter((n): n is string => Boolean(n)),
  };
}
