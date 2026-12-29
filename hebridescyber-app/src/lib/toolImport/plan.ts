// What a tool's results would add to an engagement: one finding for each problem
// on each in-scope system, however many places it was seen. Pure, so the preview
// can be tested; /api/admin/engagement-progress checks everything again.
import { scoreCvss } from "../cvss";
import { normaliseScopeHost } from "../exploitability/scope/scopeGuard";
import type { FindingSeverity } from "../findingsView";
import { hideSecrets } from "../secretText";
import type { ToolEntry, ToolResults } from "./read";
import type { ToolId } from "./tools";

const LIMITS = { title: 300, evidence: 4000, remediation: 6000 } as const;

export type ImportItem = {
  host: string;
  checkId: string;
  title: string;
  severity: FindingSeverity;
  cvssVector: string | null;
  evidence: string;
  remediation: string;
  /** listed: this very one is there already. similar: one with the same title is. */
  state: "new" | "listed" | "similar";
  ticked: boolean;
};
export type ImportPlan = { tool: ToolId; items: ImportItem[]; outOfScope: { host: string; count: number }[]; unread: number; markedWrong: number; /** Results in a file that doesn't say which system they are about. */ noSystem: number; notes: string[] };

const RANK: Record<FindingSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const sameTitle = (t: string) => t.trim().toLowerCase();
const cut = (text: string, max: number) => (text.length <= max ? text : `${text.slice(0, max - 1).trimEnd()}…`);

/** 3.0 and 3.1 have the same base metrics. Anything after a version's base metrics is left off. */
function baseVector(raw: string): string | null {
  const parts = raw.trim().toUpperCase().split("/");
  if (parts[0] === "CVSS:4.0") return scoreCvss(parts.slice(0, 12).join("/"))?.vector ?? null;
  if (!/^CVSS:3\.[01]$/.test(parts[0])) return null;
  return scoreCvss(["CVSS:3.1", ...parts.slice(1, 9)].join("/"))?.vector ?? null;
}

const checkIdOf = (tool: ToolId, key: string) => `import:${tool}:${key.replace(/[^A-Za-z0-9._-]+/g, "-").slice(0, 80) || "unnamed"}`;

const joined = (texts: readonly string[]) => [...new Set(texts.filter(Boolean))].join("\n");
/** A tool says the same about a problem every time. In a spreadsheet each row may add something. */
const wording = (tool: ToolId, texts: readonly string[]) => (tool === "csv" ? joined(texts) : (texts.find(Boolean) ?? ""));

/** Where it was seen comes first: it is the evidence, and the tool's explanation can be thousands of words. */
function evidenceOf(tool: ToolId, entries: readonly ToolEntry[]): string {
  const places = [...new Set(entries.flatMap((e) => e.places))];
  const shown: string[] = [];
  let room = 1500;
  for (const p of places.map((x) => `- ${cut(x, 300)}`)) {
    if (p.length + 1 > room) break;
    room -= p.length + 1;
    shown.push(p);
  }
  if (shown.length < places.length) shown.push(`- and ${places.length - shown.length} more`);
  const output = joined(entries.map((e) => e.output));
  // In a spreadsheet the evidence is the analyst's own words, and so is every description.
  const reported = output && (tool === "csv" ? cut(`Evidence:\n${output}`, 2500) : cut(`What the tool reported:\n${output}`, 1500));
  return [shown.length ? `Seen at:\n${shown.join("\n")}` : "", reported, wording(tool, entries.map((e) => e.about))].filter(Boolean).join("\n\n");
}

export function planImport(results: ToolResults, { scope, listed, noSystemHost }: { scope: readonly string[]; /** Which system the analyst says the results without one are about. */ noSystemHost?: string; listed: readonly { host: string; check_id: string; title: string }[] }): ImportPlan {
  const inScope = new Set(scope);
  const groups = new Map<string, { host: string; checkId: string; entries: ToolEntry[] }>();
  const outside = new Map<string, number>();
  let noSystem = 0;
  // Many results share one long explanation, so each text is only checked once.
  const checked = new Map<string, string>();
  const hide = (text: string): string => {
    let safe = checked.get(text);
    if (safe === undefined) checked.set(text, (safe = hideSecrets(text)));
    return safe;
  };
  for (const e of results.entries) {
    if (e.hosts.length === 0) noSystem++;
    const names = e.hosts.length ? e.hosts : noSystemHost ? [noSystemHost] : null;
    if (!names) continue;
    const host = names.map(normaliseScopeHost).find((h) => h !== null && inScope.has(h));
    if (!host) {
      if (e.hosts.length) outside.set(e.hosts[0], (outside.get(e.hosts[0]) ?? 0) + 1);
      continue;
    }
    const checkId = checkIdOf(results.tool, e.key);
    const id = `${host} ${checkId}`;
    const group = groups.get(id) ?? { host, checkId, entries: [] };
    // Before anything is shortened, or half a secret could get through.
    group.entries.push({ ...e, title: hide(e.title), about: hide(e.about), fix: hide(e.fix), output: hide(e.output), places: e.places.map(hide) });
    groups.set(id, group);
  }
  const have = new Set(listed.map((l) => `${l.host} ${l.check_id}`));
  const titles = new Set(listed.map((l) => `${l.host} ${sameTitle(l.title)}`));
  let otherScores = 0;
  const items = [...groups].map(([id, { host, checkId, entries }]): ImportItem => {
    const worst = entries.reduce((a, b) => (RANK[b.severity] < RANK[a.severity] ? b : a));
    const cvssVector = baseVector(worst.cvss);
    if (worst.cvss && !cvssVector) otherScores++;
    const state = have.has(id) ? "listed" : titles.has(`${host} ${sameTitle(worst.title)}`) ? "similar" : "new";
    return {
      host,
      checkId,
      title: cut(worst.title, LIMITS.title),
      severity: worst.severity,
      cvssVector,
      evidence: cut(evidenceOf(results.tool, entries), LIMITS.evidence),
      remediation: cut(wording(results.tool, entries.map((e) => e.fix)), LIMITS.remediation),
      state,
      ticked: state === "new" && (worst.severity !== "info" || results.tool === "nmap"),
    };
  });
  items.sort((a, b) => RANK[a.severity] - RANK[b.severity] || a.host.localeCompare(b.host) || a.title.localeCompare(b.title));
  const notes = otherScores ? [...results.notes, `${otherScores} ${otherScores === 1 ? "has" : "have"} a CVSS score that isn't version 3 or 4, so the score was left out.`] : results.notes;
  return { tool: results.tool, noSystem, notes, items, outOfScope: [...outside].map(([host, count]) => ({ host, count })).sort((a, b) => b.count - a.count), unread: results.unread, markedWrong: results.markedWrong };
}
