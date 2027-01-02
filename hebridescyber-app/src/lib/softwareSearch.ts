// "Which of our software contains this part?", across every parts list at once
// (/api/threats/software?find=). Pure.
import type { SkippedParts, SoftwareEcosystem, SoftwarePart } from "./softwareListParse";
import type { AffectedPart } from "./softwareLists";

export const MIN_SEARCH_CHARS = 2;
export const MAX_SEARCH_CHARS = 200;
/** Parts named in one answer. `total` counts them all. */
const MAX_FOUND = 100;

export type SearchableList = { id: string; name: string; components: SoftwarePart[] | null; skipped: SkippedParts; result: { affected: AffectedPart[] } | null };
export type FoundPart = { e: SoftwareEcosystem; n: string; v: string; /** Null when the list hasn't been checked. */ flawed: boolean | null };
export type PartSearch = {
  lists: Array<{ id: string; name: string; parts: FoundPart[] }>;
  total: number;
  /** Lists with parts we couldn't read or keep, so not finding it there doesn't rule it out. */
  incomplete: number;
};

/** "lodash@4.17" or "lodash 4.17" is a name and a version. The "@" that starts "@scope/name" isn't one. */
function read(text: string): { name: string; version: string | null } {
  const m = /^(.+?)(?:@|\s+)v?(\d[^\s@]*)$/.exec(text.trim());
  return { name: (m ? m[1] : text).trim().toLowerCase(), version: m ? m[2].toLowerCase() : null };
}
const versionMatches = (v: string, wanted: string | null) => wanted === null || v === wanted || (v.startsWith(wanted) && !/[0-9]/.test(v[wanted.length]));

export function findParts(lists: readonly SearchableList[], text: string): PartSearch {
  const { name, version } = read(text);
  let total = 0;
  const found: PartSearch["lists"] = [];
  for (const l of lists) {
    const flawed = l.result && new Set(l.result.affected.map((a) => `${a.e} ${a.n} ${a.v}`));
    const parts = (l.components ?? [])
      .filter((p) => p.n.toLowerCase().includes(name) && versionMatches(p.v.toLowerCase().replace(/^v(?=\d)/, ""), version))
      .sort((a, b) => Number(b.n.toLowerCase() === name) - Number(a.n.toLowerCase() === name) || a.n.localeCompare(b.n) || a.v.localeCompare(b.v, undefined, { numeric: true }));
    const room = MAX_FOUND - Math.min(total, MAX_FOUND);
    total += parts.length;
    if (parts.length > 0 && room > 0) found.push({ id: l.id, name: l.name, parts: parts.slice(0, room).map((p) => ({ e: p.e, n: p.n, v: p.v, flawed: flawed ? flawed.has(`${p.e} ${p.n} ${p.v}`) : null })) });
  }
  return { lists: found, total, incomplete: lists.filter((l) => Object.values(l.skipped).some((n) => n > 0)).length };
}
