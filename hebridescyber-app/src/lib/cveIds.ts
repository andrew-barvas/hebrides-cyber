// CVE ids as people type them and as tools write them. Pure, safe in the browser.

/** The most one test finding may name (migration 193). */
export const MAX_FINDING_CVES = 20;
const ONE = /^CVE-\d{4}-\d{4,}$/;

/** What a person typed, split on commas and spaces: the ids, upper case and once each, and anything that isn't one. */
export function parseCveIds(typed: string): { ids: string[]; bad: string[] } {
  const words = [...new Set(typed.split(/[\s,;]+/).filter(Boolean).map((w) => w.toUpperCase()))];
  return { ids: words.filter((w) => ONE.test(w)), bad: words.filter((w) => !ONE.test(w)) };
}

/** Every CVE id named in some text, in order, once each. */
export function cveIdsIn(...texts: ReadonlyArray<string | null | undefined>): string[] {
  const found = texts.flatMap((t) => (t ?? "").toUpperCase().match(/\bCVE-\d{4}-\d{4,}\b/g) ?? []);
  return [...new Set(found)].slice(0, MAX_FINDING_CVES);
}
