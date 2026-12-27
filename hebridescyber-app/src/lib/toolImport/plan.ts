// What a tool's results would add to an engagement: one finding for each problem
// on each in-scope system, however many places it was seen. Pure, so the preview
// can be tested; /api/admin/engagement-progress checks everything again.
import { scoreCvss31 } from "../cvss";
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
export type ImportPlan = { tool: ToolId; items: ImportItem[]; outOfScope: { host: string; count: number }[]; unread: number; markedWrong: number };

const RANK: Record<FindingSeverity, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const sameTitle = (t: string) => t.trim().toLowerCase();
const cut = (text: string, max: number) => (text.length <= max ? text : `${text.slice(0, max - 1).trimEnd()}…`);

/** 3.0 and 3.1 have the same base metrics; anything after them is left off. */
function baseVector(raw: string): string | null {
  const parts = raw.trim().toUpperCase().split("/");
  if (!/^CVSS:3\.[01]$/.test(parts[0])) return null;
  return scoreCvss31(["CVSS:3.1", ...parts.slice(1, 9)].join("/"))?.vector ?? null;
}

const checkIdOf = (tool: ToolId, key: string) => `import:${tool}:${key.replace(/[^A-Za-z0-9._-]+/g, "-").slice(0, 80) || "unnamed"}`;

/** Where it was seen comes first: it is the evidence, and the tool's explanation can be thousands of words. */
function evidenceOf(entries: readonly ToolEntry[]): string {
  const places = [...new Set(entries.flatMap((e) => e.places))];
  const shown: string[] = [];
  let room = 1500;
  for (const p of places.map((x) => `- ${cut(x, 300)}`)) {
    if (p.length + 1 > room) break;
    room -= p.length + 1;
    shown.push(p);
  }
  if (shown.length < places.length) shown.push(`- and ${places.length - shown.length} more`);
  const output = [...new Set(entries.map((e) => e.output).filter(Boolean))].join("\n");
  return [shown.length ? `Seen at:\n${shown.join("\n")}` : "", output && cut(`What the tool reported:\n${output}`, 1500), entries.find((e) => e.about)?.about ?? ""].filter(Boolean).join("\n\n");
}

export function planImport(results: ToolResults, { scope, listed }: { scope: readonly string[]; listed: readonly { host: string; check_id: string; title: string }[] }): ImportPlan {
  const inScope = new Set(scope);
  const groups = new Map<string, { host: string; checkId: string; entries: ToolEntry[] }>();
  const outside = new Map<string, number>();
  for (const e of results.entries) {
    const host = e.hosts.map(normaliseScopeHost).find((h) => h !== null && inScope.has(h));
    if (!host) {
      outside.set(e.hosts[0], (outside.get(e.hosts[0]) ?? 0) + 1);
      continue;
    }
    const checkId = checkIdOf(results.tool, e.key);
    const id = `${host} ${checkId}`;
    const group = groups.get(id) ?? { host, checkId, entries: [] };
    // Before anything is shortened, or half a secret could get through.
    group.entries.push({ ...e, title: hideSecrets(e.title), about: hideSecrets(e.about), fix: hideSecrets(e.fix), output: hideSecrets(e.output), places: e.places.map(hideSecrets) });
    groups.set(id, group);
  }
  const have = new Set(listed.map((l) => `${l.host} ${l.check_id}`));
  const titles = new Set(listed.map((l) => `${l.host} ${sameTitle(l.title)}`));
  const items = [...groups].map(([id, { host, checkId, entries }]): ImportItem => {
    const worst = entries.reduce((a, b) => (RANK[b.severity] < RANK[a.severity] ? b : a));
    const state = have.has(id) ? "listed" : titles.has(`${host} ${sameTitle(worst.title)}`) ? "similar" : "new";
    return {
      host,
      checkId,
      title: cut(worst.title, LIMITS.title),
      severity: worst.severity,
      cvssVector: baseVector(worst.cvss),
      evidence: cut(evidenceOf(entries), LIMITS.evidence),
      remediation: cut(entries.find((e) => e.fix)?.fix ?? "", LIMITS.remediation),
      state,
      ticked: state === "new" && (worst.severity !== "info" || results.tool === "nmap"),
    };
  });
  items.sort((a, b) => RANK[a.severity] - RANK[b.severity] || a.host.localeCompare(b.host) || a.title.localeCompare(b.title));
  return { tool: results.tool, items, outOfScope: [...outside].map(([host, count]) => ({ host, count })).sort((a, b) => b.count - a.count), unread: results.unread, markedWrong: results.markedWrong };
}
