// The filters and forgiving search on /threats. Pure, and safe to import in
// the browser. The filters live in the address, so a filtered view can be
// shared.
import { kindById } from "./vulnKinds";

export type VulnSource = "ours" | "cisa" | "msrc" | "oracle" | "nvd" | "ncsc";
export const SOURCE_LABELS: Record<VulnSource, string> = { ours: "Hebrides Cyber", cisa: "CISA", msrc: "Microsoft", oracle: "Oracle", nvd: "NVD", ncsc: "NCSC" };

/** One row the browser can filter: an automatic entry or one of our advisories. */
export type ListItem = {
  /** Unique: the CVE, or an advisory's slug. */
  key: string;
  href: string;
  cves: string[];
  product: string;
  vendor: string | null;
  name: string;
  kind: string;
  /** YYYY-MM-DD */
  date: string;
  exploited: boolean;
  ransomware: boolean;
  critical: boolean;
  score: number | null;
  /** Weakness types the sources state, e.g. "CWE-79". */
  cwes: string[];
  /** FIRST's EPSS score, 0 to 1. */
  epss: number | null;
  sources: VulnSource[];
  /** Other products it affects, to search by. */
  also?: string;
};

export type VulnFilter = { q: string; source: string; status: string; kind: string; cwe: string; likelihood: string; vendor: string; days: string; sort: string };
export const NO_VULN_FILTER: VulnFilter = { q: "", source: "", status: "", kind: "", cwe: "", likelihood: "", vendor: "", days: "", sort: "" };
const KEYS = Object.keys(NO_VULN_FILTER) as Array<keyof VulnFilter>;

export const STATUS_OPTIONS = [
  { value: "exploited", label: "Being exploited" },
  { value: "ransomware", label: "Used in ransomware" },
  { value: "critical", label: "Rated critical" },
];
/** At least this chance, by EPSS, that attackers somewhere use the flaw in the next 30 days. */
export const LIKELIHOOD_OPTIONS = [
  { value: "50", label: "50% or more" },
  { value: "10", label: "10% or more" },
  { value: "1", label: "1% or more" },
];
export const DAYS_OPTIONS = [
  { value: "1", label: "Since yesterday" },
  { value: "7", label: "Last 7 days" },
  { value: "30", label: "Last 30 days" },
];

/** Reads the filters from an address. Anything unexpected is ignored or simply matches nothing. */
export function filterFromParams(get: (key: string) => string | null | undefined): VulnFilter {
  const f = { ...NO_VULN_FILTER };
  for (const k of KEYS) f[k] = (get(k) ?? "").slice(0, 100);
  if (!DAYS_OPTIONS.some((o) => o.value === f.days)) f.days = "";
  if (!LIKELIHOOD_OPTIONS.some((o) => o.value === f.likelihood)) f.likelihood = "";
  return f;
}

/** "?q=exchange&status=exploited", or "" with no filter. */
export function filterToQuery(f: VulnFilter): string {
  const p = new URLSearchParams();
  for (const k of KEYS) if (f[k].trim()) p.set(k, f[k].trim());
  const s = p.toString();
  return s ? `?${s}` : "";
}

export const activeFilters = (f: VulnFilter): number => KEYS.filter((k) => k !== "sort" && f[k].trim()).length;

// ---- Search ---------------------------------------------------------------------

const plain = (s: string) => s.toLowerCase().normalize("NFKD").replace(/[\u0300-\u036f]/g, "");
const wordsOf = (s: string) => plain(s).split(/[^a-z0-9]+/).filter(Boolean);
const ALIASES: Record<string, string> = { ms: "microsoft", msft: "microsoft", iphone: "ios", ipad: "ipados" };

/** Every word a row can be found by. "Next.js" is also "nextjs", and "Big-IP" also "bigip". */
function itemWords(i: ListItem): string[] {
  const kind = kindById(i.kind);
  const text = [i.name, i.product, i.vendor ?? "", i.also ?? "", kind.label, kind.also, ...i.cves, ...i.cwes, ...i.sources.map((s) => SOURCE_LABELS[s])].join(" ");
  const joined = text.split(/\s+/).map((w) => plain(w).replace(/[^a-z0-9]/g, ""));
  return [...new Set([...wordsOf(text), ...joined])].filter(Boolean);
}

/** Are two words at most `max` typing slips apart (a letter missed, added, changed, or two swapped)? */
export function withinSlips(a: string, b: string, max: number): boolean {
  if (Math.abs(a.length - b.length) > max) return false;
  let before: number[] = [];
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const row = [i];
    for (let j = 1; j <= b.length; j++) {
      const same = a[i - 1] === b[j - 1] ? 0 : 1;
      row[j] = Math.min(prev[j] + 1, row[j - 1] + 1, prev[j - 1] + same);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) row[j] = Math.min(row[j], before[j - 2] + 1);
    }
    before = prev;
    prev = row;
  }
  return prev[b.length] <= max;
}

/** Short words must start a word ("rce" isn't in "Vercel"); longer ones can be anywhere in one. */
const exactHit = (term: string, words: string[]) => words.some((w) => (term.length < 4 ? w.startsWith(term) : w.includes(term)));

/** A near miss. Never for a term with a digit: the CVE one number away is a different flaw. */
function closeHit(term: string, words: string[]): boolean {
  if (exactHit(term, words)) return true;
  if (term.length < 4 || /\d/.test(term)) return false;
  const max = term.length >= 8 ? 2 : 1;
  // Against the start of longer words too, so "exchnage" and a half-typed "micorsof" both work.
  return words.some((w) => withinSlips(term, w, max) || (w.length > term.length && withinSlips(term, w.slice(0, term.length), max)));
}

/** Rows matching every word. Spelling is only forgiven when nothing matches as typed, and `close` says so. */
export function searchItems<T extends ListItem>(items: T[], q: string): { items: T[]; close: boolean } {
  const terms = wordsOf(q).map((t) => ALIASES[t] ?? t);
  if (terms.length === 0) return { items, close: false };
  const indexed = items.map((item) => ({ item, words: itemWords(item) }));
  const run = (hit: (t: string, w: string[]) => boolean) => indexed.filter(({ words }) => terms.every((t) => hit(t, words))).map((x) => x.item);
  const exact = run(exactHit);
  if (exact.length > 0) return { items: exact, close: false };
  const close = run(closeHit);
  return { items: close, close: close.length > 0 };
}

/** Everything but the search. `today` is YYYY-MM-DD, from the server, so both renders agree. */
function passes(i: ListItem, f: VulnFilter, today: string): boolean {
  if (f.source && !i.sources.includes(f.source as VulnSource)) return false;
  if (f.status === "exploited" && !i.exploited) return false;
  if (f.status === "ransomware" && !i.ransomware) return false;
  if (f.status === "critical" && !i.critical) return false;
  if (f.kind && i.kind !== f.kind) return false;
  if (f.cwe && !i.cwes.includes(f.cwe)) return false;
  if (f.likelihood && (i.epss === null || i.epss * 100 < Number(f.likelihood))) return false;
  if (f.vendor && i.vendor !== f.vendor) return false;
  if (f.days && i.date < new Date(Date.parse(today) - Number(f.days) * 86_400_000).toISOString().slice(0, 10)) return false;
  return true;
}

export function filterItems<T extends ListItem>(items: T[], f: VulnFilter, today: string): { items: T[]; close: boolean } {
  return searchItems(items.filter((i) => passes(i, f, today)), f.q);
}

// ---- Grouping ---------------------------------------------------------------------

/** One product's entries under one heading (a day, or everything when sorted by name). */
export type ItemGroup<T extends ListItem = ListItem> = { product: string; items: T[] };
export type ItemDay<T extends ListItem = ListItem> = { date: string; count: number; groups: ItemGroup<T>[] };

export function groupByProduct<T extends ListItem>(items: T[]): ItemGroup<T>[] {
  const by = new Map<string, T[]>();
  for (const i of items) by.set(i.product, [...(by.get(i.product) ?? []), i]);
  return [...by].map(([product, list]) => ({ product, items: list })).sort((a, b) => a.product.localeCompare(b.product, "en-GB"));
}

/** Days newest first. Within a day: ransomware, then being exploited, then the rest, each by name. */
export function groupByDay<T extends ListItem>(items: T[]): ItemDay<T>[] {
  const by = new Map<string, T[]>();
  for (const i of items) by.set(i.date, [...(by.get(i.date) ?? []), i]);
  const rank = (g: ItemGroup) => (g.items.some((i) => i.ransomware) ? 0 : g.items.some((i) => i.exploited) ? 1 : 2);
  return [...by]
    .sort(([a], [b]) => b.localeCompare(a))
    .map(([date, list]) => ({ date, count: list.length, groups: groupByProduct(list).sort((a, b) => rank(a) - rank(b)) }));
}
