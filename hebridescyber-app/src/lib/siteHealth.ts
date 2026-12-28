// What site health is and how its numbers read, for the report page and the
// alert. No server imports: the measuring is in scanners/siteHealth.ts.

export const ACCESSIBILITY_IMPACTS = ["critical", "serious", "moderate", "minor"] as const;
export type AccessibilityImpact = (typeof ACCESSIBILITY_IMPACTS)[number];

export type AccessibilityIssue = { id: string; impact: AccessibilityImpact | null; help: string; helpUrl: string | null; /** Places on the page. */ count: number; /** Selectors of a few of them. */ examples: string[] };
/** Times count from the moment the visit began. null: this visit couldn't tell. */
export type SpeedNumbers = { firstResponseMs: number | null; firstPaintMs: number | null; largestPaintMs: number | null; loadMs: number | null; requests: number; bytes: number | null } & Partial<Smoothness>;
/** Absent on scans from before these were measured. */
type Smoothness = {
  /** How much the page moved about while loading: Google's Cumulative Layout Shift. */
  layoutShift: number | null;
  /** How long scripts kept the page from answering a tap or click: Total Blocking Time. */
  blockedMs: number | null;
  /** Where the time to the main content went. */
  mainContent: { what: string; answerMs: number; waitMs: number; downloadMs: number; drawMs: number } | null;
  /** The page hadn't finished loading when we stopped waiting. */
  unfinished: true;
};
export type OutsideSource = { host: string; requests: number; scripts: number; bytes: number | null; slowestMs: number | null };

/** How long the phone visit waits for the page to finish. */
export const PHONE_WAIT_SECONDS = 25;

export const FILE_KINDS = ["page", "style", "script", "image", "font", "data", "other"] as const;
export type FileKind = (typeof FILE_KINDS)[number];
/** One file the page loaded. `path` never holds the part after "?". */
export type LoadedFile = { host: string; path: string; kind: FileKind; startMs: number; ms: number; bytes: number | null; blocking: boolean };
export type MissingFile = { host: string; path: string; kind: FileKind; status: number };

export const SAVING_IDS = ["blocking", "uncompressed", "heavy-image", "oversized-image", "late-image", "short-cache"] as const;
export type SavingId = (typeof SAVING_IDS)[number];
export type Saving = { id: SavingId; total: number; files: Array<{ host: string; path: string; bytes: number | null }> };

/** What search engines and shared links read. Lengths, not the words: 0 is "none". */
export type PageBasics = { titleLength: number; descriptionLength: number; headings: number; language: boolean; fitsPhones: boolean; canonical: boolean; sharePreview: boolean; hiddenFromSearch: boolean };

/** A part that is null wasn't checked, which is not the same as nothing found. The optional parts are absent on older scans. */
export type SiteHealth = {
  speed: SpeedNumbers | null;
  accessibility: { rules: number; issues: AccessibilityIssue[] } | null;
  outside: { total: number; sources: OutsideSource[] } | null;
  /** The same page on an ordinary phone with a slow connection. */
  phone?: SpeedNumbers | null;
  timeline?: { total: number; files: LoadedFile[] } | null;
  savings?: Saving[] | null;
  missing?: { total: number; files: MissingFile[] } | null;
  basics?: PageBasics | null;
};

export const formatMs = (ms: number | null): string => (ms === null ? "Not measured" : ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`);
export const formatBytes = (bytes: number | null): string => (bytes === null ? "Unknown" : bytes >= 1_000_000 ? `${(bytes / 1_000_000).toFixed(1)} MB` : `${Math.round(bytes / 1000)} KB`);

/** Do two addresses open the same page? Its host is compared elsewhere. */
export function samePage(a: string, b: string): boolean {
  const page = (url: string) => {
    const u = new URL(url);
    return `${u.pathname.replace(/\/$/, "")}${u.search}`;
  };
  try {
    return page(a) === page(b);
  } catch {
    return false;
  }
}

/** Fewer than this and there is no "usual". */
const MIN_USUAL = 3;
const MAX_USUAL = 5;
const SLOWER_BY = 1.5;
const SLOWER_BY_MS = 1_500;

const median = (values: number[]): number => {
  const v = [...values].sort((a, b) => a - b);
  const mid = v.length >> 1;
  return v.length % 2 ? v[mid] : Math.round((v[mid - 1] + v[mid]) / 2);
};

/**
 * Has the site become slower? `earlier` is the scans before this one, newest
 * first. Yes only when this scan and the one before it are both far above what
 * the scans before those two usually measured, and only the first time, so a
 * site that stays slow is mentioned once.
 */
export function slowedDown(nowMs: number | null, earlier: number[]): { nowMs: number; usualMs: number } | null {
  const [previous, ...before] = earlier;
  if (nowMs === null || before.length < MIN_USUAL) return null;
  const usualMs = median(before.slice(0, MAX_USUAL));
  const slow = (ms: number) => ms >= usualMs * SLOWER_BY && ms - usualMs >= SLOWER_BY_MS;
  return slow(nowMs) && slow(previous) && !slow(before[0]) ? { nowMs, usualMs } : null;
}

/** One earlier or present visit, for the trend. */
export type SpeedPoint = { date: string; ms: number };

/** In words, against the limits Google publishes for when the largest thing on a page is shown (web.dev/articles/lcp). */
export function speedRating(largestPaintMs: number | null): { tone: "brand" | "warning" | "danger"; text: string } | null {
  if (largestPaintMs === null) return null;
  if (largestPaintMs <= 2_500) return { tone: "brand", text: "Good: within Google's 2.5 s guide" };
  if (largestPaintMs <= 4_000) return { tone: "warning", text: "Could be faster: over Google's 2.5 s guide" };
  return { tone: "danger", text: "Slow: over Google's 4 s limit" };
}

type Rating = NonNullable<ReturnType<typeof speedRating>>;

/** Against the limits Google publishes for Cumulative Layout Shift (web.dev/articles/cls). */
export function shiftRating(shift: number | null | undefined): Rating | null {
  if (shift === null || shift === undefined) return null;
  if (shift <= 0.1) return { tone: "brand", text: "Good: stays still as it loads" };
  if (shift <= 0.25) return { tone: "warning", text: "Moves about a little as it loads" };
  return { tone: "danger", text: "Moves about a lot: people can tap the wrong thing" };
}

/** Against Lighthouse's limits for Total Blocking Time (developer.chrome.com/docs/lighthouse/performance/lighthouse-total-blocking-time). */
export function blockedRating(ms: number | null | undefined): Rating | null {
  if (ms === null || ms === undefined) return null;
  if (ms <= 200) return { tone: "brand", text: "Good: answers taps and clicks quickly" };
  if (ms <= 600) return { tone: "warning", text: "Can feel slow to answer a tap or click" };
  return { tone: "danger", text: "Can seem frozen while it loads" };
}

export type BasicCheck = { id: string; ok: boolean; text: string };

/** Google cuts longer ones off; there is no fixed limit, so these are where most are cut. */
const LONG_TITLE = 65;
const LONG_DESCRIPTION = 165;

export function basicChecks(b: PageBasics): BasicCheck[] {
  return [
    { id: "search", ok: !b.hiddenFromSearch, text: b.hiddenFromSearch ? "The page asks search engines not to list it" : "Search engines are allowed to list the page" },
    { id: "title", ok: b.titleLength > 0 && b.titleLength <= LONG_TITLE, text: b.titleLength === 0 ? "The page has no title" : b.titleLength > LONG_TITLE ? `The title is ${b.titleLength} characters, so search results will probably cut it off` : "The title is there, and short enough to show in full" },
    { id: "description", ok: b.descriptionLength > 0 && b.descriptionLength <= LONG_DESCRIPTION, text: b.descriptionLength === 0 ? "The page has no description for search results" : b.descriptionLength > LONG_DESCRIPTION ? `The description is ${b.descriptionLength} characters, so search results will probably cut it off` : "The description for search results is there" },
    { id: "heading", ok: b.headings > 0, text: b.headings > 0 ? "The page has a main heading" : "The page has no main heading (h1)" },
    { id: "phones", ok: b.fitsPhones, text: b.fitsPhones ? "The page is set up to fit phone screens" : "The page isn't set up to fit phone screens" },
    { id: "language", ok: b.language, text: b.language ? "The page says which language it is in" : "The page doesn't say which language it is in" },
    { id: "canonical", ok: b.canonical, text: b.canonical ? "The page names its main address" : "The page doesn't name its main address, so copies can compete in search results" },
    { id: "share", ok: b.sharePreview, text: b.sharePreview ? "Shared links show a title and picture" : "Shared links won't show a chosen title and picture" },
  ];
}

export type BrokenLink = { url: string; status: number; linkedFrom: string };

/** Links to pages that aren't there, from the pages the scan's crawl read. null: no crawl to go by. */
export function brokenLinks(crawl: unknown): { pages: number; complete: boolean; links: BrokenLink[] } | null {
  const c = crawl as { status?: string; pages?: Array<{ url: string; status: number; linkedFrom?: string }>; tracksLinks?: boolean } | null | undefined;
  if (!c || !c.tracksLinks || !Array.isArray(c.pages) || (c.status !== "checked" && c.status !== "partial")) return null;
  return {
    pages: c.pages.length,
    complete: c.status === "checked",
    links: c.pages.flatMap((p) => ((p.status === 404 || p.status === 410) && p.linkedFrom ? { url: p.url, status: p.status, linkedFrom: p.linkedFrom } : [])),
  };
}
