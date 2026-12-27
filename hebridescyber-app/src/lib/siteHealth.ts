// What site health is and how its numbers read, for the report page and the
// alert. No server imports: the measuring is in scanners/siteHealth.ts.

export const ACCESSIBILITY_IMPACTS = ["critical", "serious", "moderate", "minor"] as const;
export type AccessibilityImpact = (typeof ACCESSIBILITY_IMPACTS)[number];

export type AccessibilityIssue = { id: string; impact: AccessibilityImpact | null; help: string; helpUrl: string | null; /** Places on the page. */ count: number; /** Selectors of a few of them. */ examples: string[] };
/** Times count from the moment the visit began. null: this visit couldn't tell. */
export type SpeedNumbers = { firstResponseMs: number | null; firstPaintMs: number | null; largestPaintMs: number | null; loadMs: number | null; requests: number; bytes: number | null };
export type OutsideSource = { host: string; requests: number; scripts: number; bytes: number | null; slowestMs: number | null };

/** A part that is null wasn't checked, which is not the same as nothing found. */
export type SiteHealth = {
  speed: SpeedNumbers | null;
  accessibility: { rules: number; issues: AccessibilityIssue[] } | null;
  outside: { total: number; sources: OutsideSource[] } | null;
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
