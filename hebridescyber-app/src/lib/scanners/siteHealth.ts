// Site health: how quickly the page loaded, what it loads from other
// companies, and the accessibility problems a machine can find. Read from the
// one visit playwright.ts already makes, after everything that visit is for,
// so it asks the site for nothing more and can't affect a finding or the score.
//
// Evidence discipline: a part that couldn't be read is null, "not checked",
// never an empty list. What the page answers is untrusted (its own scripts run
// in the same place), so every value is checked and cut to size here.
//
// The accessibility rules are axe-core's (Deque Systems, MPL-2.0, used
// unmodified). Automatic rules find some problems and never show that a page
// is accessible; the wording that says so is in src/components/SiteHealthSection.tsx.
import { readFile } from "node:fs/promises";
import path from "node:path";
import type { Page, Request } from "playwright";
import { ACCESSIBILITY_IMPACTS, type AccessibilityIssue, type OutsideSource, type SiteHealth } from "../siteHealth";
import { isWithinDomain, ownerDomain } from "./registrableDomain";

export const MAX_OUTSIDE_SOURCES = 20;
const MAX_REQUESTS = 1_500;
const MAX_ISSUES = 60;
const MAX_EXAMPLES = 3;
const WARM_UP_MS = 10_000;
const SPEED_WAIT_MS = 5_000;
const SIZES_WAIT_MS = 5_000;
const AXE_WAIT_MS = 20_000;

// Strings, not functions: the worker's compiler adds helpers to functions that
// don't exist in the page. Neither string holds anything from outside.
const READ_SPEED = `new Promise((done) => {
  let largest = null;
  const finish = () => {
    const nav = performance.getEntriesByType("navigation")[0];
    const first = performance.getEntriesByName("first-contentful-paint")[0];
    done({ firstResponse: nav && nav.responseStart, firstPaint: first && first.startTime, largestPaint: largest, load: nav && nav.loadEventEnd });
  };
  try {
    new PerformanceObserver((list) => { for (const e of list.getEntries()) largest = e.startTime; finish(); }).observe({ type: "largest-contentful-paint", buffered: true });
  } catch {}
  setTimeout(finish, 1000);
})`;
// iframes and preload off: the first would test other companies' pages, the second fetches stylesheets again.
const RUN_AXE = `axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] }, resultTypes: ["violations"], iframes: false, preload: false }).then((r) => ({
  rules: r.passes.length + r.violations.length,
  issues: r.violations.map((v) => ({ id: v.id, impact: v.impact, help: v.help, helpUrl: v.helpUrl, count: v.nodes.length, examples: v.nodes.slice(0, ${MAX_EXAMPLES}).map((n) => String(n.target)) })),
}))`;

/**
 * Draws one local page, so the browser's own start-up isn't counted in the
 * site's paint times: measured, it adds one to two and a half seconds to the
 * first page of a new browser. Asks no site for anything. False: still cold.
 */
export async function warmUp(page: Page): Promise<boolean> {
  return (await within(WARM_UP_MS, async () => {
    await page.setContent("<p>.</p>");
    await page.screenshot({ type: "jpeg", quality: 10 });
    return true;
  })) === true;
}

/** Everything the page finishes loading from now on. */
export function watchRequests(page: Page): Request[] {
  const seen: Request[] = [];
  page.on("requestfinished", (r) => {
    if (seen.length < MAX_REQUESTS) seen.push(r);
  });
  return seen;
}

/** The answer, or null when it fails or takes too long. */
async function within<T>(ms: number, work: () => Promise<T>): Promise<T | null> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<null>((done) => {
    timer = setTimeout(() => done(null), ms);
  });
  try {
    return await Promise.race([work(), late]);
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

const record = (v: unknown): Record<string, unknown> => (v && typeof v === "object" ? (v as Record<string, unknown>) : {});
const ms = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) && v > 0 ? Math.round(v) : null);
const text = (v: unknown, max: number): string => (typeof v === "string" ? v.slice(0, max) : "");
const count = (v: unknown): number => (typeof v === "number" && Number.isInteger(v) && v > 0 ? v : 0);

type Loaded = { host: string; script: boolean; bytes: number | null; ms: number | null };

async function readRequests(requests: Request[]): Promise<Loaded[]> {
  // All of them share one limit, so a slow answer costs its own size only.
  const sizes = requests.map(() => null as number | null);
  await within(SIZES_WAIT_MS, () =>
    Promise.all(
      requests.map(async (r, i) => {
        const s = await r.sizes().catch(() => null);
        // The browser can report an empty body as slightly negative; with the headers it comes right.
        if (s) sizes[i] = Math.max(0, s.responseBodySize + s.responseHeadersSize);
      })
    )
  );
  return requests.map((r, i) => ({ host: new URL(r.url()).hostname, script: r.resourceType() === "script", bytes: sizes[i], ms: ms(r.timing().responseEnd) }));
}

/** The sum, or null when any part of it isn't known. */
const total = (values: Array<number | null>): number | null => values.reduce((sum, v) => (sum === null || v === null ? null : sum + v), 0 as number | null);

function outsideSources(loaded: Loaded[], ownHosts: string[]): SiteHealth["outside"] {
  if (loaded.length === 0) return null;
  const isOwn = (host: string) => ownHosts.some((own) => host === own || isWithinDomain(host, ownerDomain(own) ?? own));
  const byHost = new Map<string, Loaded[]>();
  for (const l of loaded) if (!isOwn(l.host)) byHost.set(l.host, [...(byHost.get(l.host) ?? []), l]);
  const sources = [...byHost].map(([host, list]): OutsideSource => {
    const times = list.flatMap((l) => l.ms ?? []);
    return { host, requests: list.length, scripts: list.filter((l) => l.script).length, bytes: total(list.map((l) => l.bytes)), slowestMs: times.length > 0 ? Math.max(...times) : null };
  });
  sources.sort((a, b) => (b.bytes ?? -1) - (a.bytes ?? -1) || a.host.localeCompare(b.host));
  return { total: sources.length, sources: sources.slice(0, MAX_OUTSIDE_SOURCES) };
}

/** An element's selector, without what its attributes hold: a link's address can
 *  carry a token, and a field's value can be someone's details. */
const selector = (v: unknown): string => text(v, 5_000).replace(/\[([\w:\\-]+)[~|^$*]?="(?:\\.|[^"\\])*(?:"\]|$)/g, (whole, name: string) => (/^(name|type|role)$/.test(name) ? whole : `[${name}]`)).slice(0, 120);

function readIssue(value: unknown): AccessibilityIssue[] {
  const v = record(value);
  const id = text(v.id, 60);
  const affected = count(v.count);
  if (!id || affected === 0) return [];
  const url = text(v.helpUrl, 200);
  return [
    {
      id,
      impact: ACCESSIBILITY_IMPACTS.find((i) => i === v.impact) ?? null,
      help: text(v.help, 200),
      helpUrl: url.startsWith("https://dequeuniversity.com/") ? url : null,
      count: affected,
      examples: (Array.isArray(v.examples) ? v.examples : []).slice(0, MAX_EXAMPLES).flatMap((e) => selector(e) || []),
    },
  ];
}

async function readAccessibility(page: Page): Promise<SiteHealth["accessibility"]> {
  const answer = await within(AXE_WAIT_MS, async () => {
    await page.evaluate(`${await readFile(path.join(process.cwd(), "node_modules", "axe-core", "axe.min.js"), "utf8")};0`);
    return page.evaluate(RUN_AXE);
  });
  const found = record(answer);
  const rules = count(found.rules);
  if (rules === 0 || !Array.isArray(found.issues)) return null;
  return { rules, issues: found.issues.slice(0, MAX_ISSUES).flatMap(readIssue) };
}

/** Never throws, and gives up on a page that stops answering. `ownUrls`: the address scanned and the one it ended at. `warm`: see warmUp. */
export async function collectSiteHealth(page: Page, requests: Request[], ownUrls: string[], warm: boolean): Promise<SiteHealth> {
  // Fixed now: a page that keeps polling would add to it while we read.
  const finished = requests.filter((r) => /^https?:/.test(r.url()));
  const [timing, loaded] = await Promise.all([within(SPEED_WAIT_MS, () => page.evaluate(READ_SPEED)), readRequests(finished)]);
  const t = record(timing);
  return {
    speed: timing
      ? { firstResponseMs: ms(t.firstResponse), firstPaintMs: warm ? ms(t.firstPaint) : null, largestPaintMs: warm ? ms(t.largestPaint) : null, loadMs: ms(t.load), requests: loaded.length, bytes: loaded.length > 0 ? total(loaded.map((l) => l.bytes)) : null }
      : null,
    outside: outsideSources(loaded, ownUrls.map((u) => new URL(u).hostname)),
    accessibility: await readAccessibility(page),
  };
}
