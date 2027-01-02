// Site health: how quickly the page loaded and what held it up, what it loads
// from other companies, what search engines read, and the accessibility
// problems a machine can find. Read from the visit playwright.ts already
// makes, after everything that visit is for, so it can't affect a finding or
// the score. One part asks the site for more: visitAsPhone opens the page once
// more, as a phone would.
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
import type { Browser, Page, Request } from "playwright";
import { ACCESSIBILITY_IMPACTS, PHONE_WAIT_SECONDS, SAVING_IDS, type AccessibilityIssue, type FileKind, type OutsideSource, type PageBasics, type Saving, type SavingId, type SiteHealth, type SpeedNumbers } from "../siteHealth";
import { keepBrowserOut } from "../leftOut";
import { isWithinDomain, ownerDomain } from "./registrableDomain";

export const MAX_OUTSIDE_SOURCES = 20;
const MAX_REQUESTS = 1_500;
const MAX_ISSUES = 60;
const MAX_EXAMPLES = 3;
const WARM_UP_MS = 10_000;
const SPEED_WAIT_MS = 5_000;
const SIZES_WAIT_MS = 5_000;
const AXE_WAIT_MS = 20_000;
const PAGE_WAIT_MS = 5_000;
export const MAX_TIMELINE_FILES = 60;
const MAX_FILES_PER_LIST = 10;

/** An ordinary phone on a slow connection, close to what Google's own test uses. */
const PHONE = { width: 412, height: 823, downloadBytesPerSecond: (1.6 * 1024 * 1024) / 8, uploadBytesPerSecond: (750 * 1024) / 8, delayMs: 150, slowerProcessor: 4 };
const PHONE_AGENT = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{version} Mobile Safari/537.36";
const PHONE_ANSWER_MS = 10_000;
const PHONE_LOAD_MS = PHONE_WAIT_SECONDS * 1000;
const PHONE_TOTAL_MS = 45_000;

// A file worth mentioning: smaller ones aren't what slows a page.
const WORTH_COMPRESSING = 10_000;
const HEAVY_IMAGE = 200_000;
const WORTH_RESIZING = 50_000;
const WORTH_KEEPING = 5_000;
const WEEK_SECONDS = 7 * 24 * 60 * 60;

// Strings, not functions: the worker's compiler adds helpers to functions that
// don't exist in the page. Neither string holds anything from outside.
// Layout shift is the worst burst: moves less than a second apart, five seconds at most (web.dev/articles/cls).
// Blocking time is what each script ran beyond 50 ms, after something was first shown.
const READ_SPEED = `new Promise((done) => {
  const seen = {};
  const watch = (type) => {
    if (!(PerformanceObserver.supportedEntryTypes || []).includes(type)) return;
    seen[type] = [];
    new PerformanceObserver((list) => { seen[type].push(...list.getEntries()); }).observe({ type, buffered: true });
  };
  const finish = () => {
    const nav = performance.getEntriesByType("navigation")[0];
    const first = performance.getEntriesByName("first-contentful-paint")[0];
    const paint = (seen["largest-contentful-paint"] || []).at(-1);
    let shift = null;
    if (seen["layout-shift"]) {
      let burst = 0, from = 0, last = 0;
      shift = 0;
      for (const e of seen["layout-shift"]) {
        if (e.hadRecentInput) continue;
        if (burst && e.startTime - last < 1000 && e.startTime - from < 5000) burst += e.value;
        else { burst = e.value; from = e.startTime; }
        last = e.startTime;
        shift = Math.max(shift, burst);
      }
    }
    const blocked = seen.longtask && first ? seen.longtask.reduce((sum, e) => sum + Math.max(0, e.startTime + e.duration - Math.max(e.startTime + 50, first.startTime)), 0) : null;
    let main = null;
    if (paint && nav) {
      const file = paint.url ? performance.getEntriesByName(paint.url).find((e) => e.entryType === "resource") : null;
      const el = paint.element;
      main = {
        what: el ? el.tagName.toLowerCase() + (el.id ? "#" + el.id : "") + (typeof el.className === "string" && el.className.trim() ? "." + el.className.trim().split(/\\s+/).slice(0, 2).join(".") : "") : "",
        asked: file ? file.requestStart || file.startTime : null,
        arrived: file ? file.responseEnd : null,
      };
    }
    done({ firstResponse: nav && nav.responseStart, firstPaint: first && first.startTime, largestPaint: paint && paint.startTime, load: nav && nav.loadEventEnd, shift, blocked, main });
  };
  try { ["largest-contentful-paint", "layout-shift", "longtask"].forEach(watch); } catch {}
  setTimeout(finish, 1000);
})`;
// What search engines read, which files held up the first paint, and how big each image is shown.
const READ_PAGE = `(() => {
  const meta = (name) => { const m = document.querySelector('meta[name="' + name + '" i], meta[property="' + name + '" i]'); return m ? (m.getAttribute("content") || "").trim() : ""; };
  return {
    basics: {
      title: document.title.trim().length,
      description: meta("description").length,
      headings: document.querySelectorAll("h1").length,
      language: Boolean((document.documentElement.getAttribute("lang") || "").trim()),
      fitsPhones: /width\\s*=\\s*device-width/i.test(meta("viewport")),
      canonical: Boolean(document.querySelector('link[rel~="canonical" i][href]')),
      sharePreview: Boolean(meta("og:title") && meta("og:image")),
      hidden: /\\b(noindex|none)\\b/i.test(meta("robots") + "," + meta("googlebot")),
    },
    blocking: performance.getEntriesByType("resource").filter((e) => e.renderBlockingStatus === "blocking").slice(0, 200).map((e) => e.name),
    images: [...document.images].slice(0, 500).map((i) => { const at = i.getBoundingClientRect(); return { url: i.currentSrc, real: i.naturalWidth, shown: at.width, late: i.loading === "lazy", below: at.top + scrollY > innerHeight * 2 }; }),
  };
})()`;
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

type Loaded = {
  url: string;
  host: string;
  path: string;
  kind: FileKind;
  script: boolean;
  bytes: number | null;
  ms: number | null;
  startedAt: number;
  status: number | null;
  headers: Record<string, string> | null;
};

const KINDS: Record<string, FileKind> = { document: "page", stylesheet: "style", script: "script", image: "image", font: "font", xhr: "data", fetch: "data" };

async function readRequests(requests: Request[]): Promise<Loaded[]> {
  // All of them share one limit, so a slow answer costs its own size only.
  const sizes = requests.map(() => null as number | null);
  const answers = requests.map(() => null as { status: number; headers: Record<string, string> } | null);
  await within(SIZES_WAIT_MS, () =>
    Promise.all(
      requests.map(async (r, i) => {
        const response = await r.response().catch(() => null);
        if (response) answers[i] = { status: response.status(), headers: response.headers() };
        const s = await r.sizes().catch(() => null);
        // The browser can report an empty body as slightly negative; with the headers it comes right.
        if (s) sizes[i] = Math.max(0, s.responseBodySize + s.responseHeadersSize);
      })
    )
  );
  return requests.map((r, i) => {
    const url = new URL(r.url());
    const timing = r.timing();
    return {
      url: r.url(),
      host: url.hostname,
      // Without what follows "?", which can carry a token.
      path: url.pathname.slice(0, 120),
      kind: KINDS[r.resourceType()] ?? "other",
      script: r.resourceType() === "script",
      bytes: sizes[i],
      ms: ms(timing.responseEnd),
      startedAt: timing.startTime,
      status: answers[i]?.status ?? null,
      headers: answers[i]?.headers ?? null,
    };
  });
}

/** The sum, or null when any part of it isn't known. */
const total = (values: Array<number | null>): number | null => values.reduce((sum, v) => (sum === null || v === null ? null : sum + v), 0 as number | null);

const ownedBy = (ownHosts: string[]) => (host: string) => ownHosts.some((own) => host === own || isWithinDomain(host, ownerDomain(own) ?? own));

function outsideSources(loaded: Loaded[], isOwn: (host: string) => boolean): SiteHealth["outside"] {
  if (loaded.length === 0) return null;
  const byHost = new Map<string, Loaded[]>();
  for (const l of loaded) if (!isOwn(l.host)) byHost.set(l.host, [...(byHost.get(l.host) ?? []), l]);
  const sources = [...byHost].map(([host, list]): OutsideSource => {
    const times = list.flatMap((l) => l.ms ?? []);
    return { host, requests: list.length, scripts: list.filter((l) => l.script).length, bytes: total(list.map((l) => l.bytes)), slowestMs: times.length > 0 ? Math.max(...times) : null };
  });
  sources.sort((a, b) => (b.bytes ?? -1) - (a.bytes ?? -1) || a.host.localeCompare(b.host));
  return { total: sources.length, sources: sources.slice(0, MAX_OUTSIDE_SOURCES) };
}

function speedNumbers(timing: unknown, loaded: Loaded[], warm: boolean): SpeedNumbers | null {
  if (!timing) return null;
  const t = record(timing);
  const main = record(t.main);
  const firstResponseMs = ms(t.firstResponse);
  const largestPaintMs = warm ? ms(t.largestPaint) : null;
  let mainContent: SpeedNumbers["mainContent"] = null;
  if (firstResponseMs !== null && largestPaintMs !== null && largestPaintMs >= firstResponseMs) {
    // Text needs no file of its own, so nothing was waited for or downloaded.
    const within = (v: unknown, from: number) => Math.min(largestPaintMs, Math.max(from, ms(v) ?? from));
    const asked = within(main.asked, firstResponseMs);
    const arrived = within(main.arrived, asked);
    mainContent = { what: selector(main.what), answerMs: firstResponseMs, waitMs: asked - firstResponseMs, downloadMs: arrived - asked, drawMs: largestPaintMs - arrived };
  }
  const zeroOrMore = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) && v >= 0 ? v : null);
  const shift = zeroOrMore(t.shift);
  const blocked = zeroOrMore(t.blocked);
  return {
    firstResponseMs,
    firstPaintMs: warm ? ms(t.firstPaint) : null,
    largestPaintMs,
    loadMs: ms(t.load),
    requests: loaded.length,
    bytes: loaded.length > 0 ? total(loaded.map((l) => l.bytes)) : null,
    layoutShift: shift === null ? null : Math.round(shift * 1000) / 1000,
    blockedMs: blocked === null ? null : Math.round(blocked),
    mainContent,
  };
}

function timeline(loaded: Loaded[], blocking: Set<string>): SiteHealth["timeline"] {
  const timed = loaded.filter((l) => l.startedAt > 0 && l.ms !== null).sort((a, b) => a.startedAt - b.startedAt);
  if (timed.length === 0) return null;
  const files = timed.slice(0, MAX_TIMELINE_FILES).map((l) => ({ host: l.host, path: l.path, kind: l.kind, startMs: Math.round(l.startedAt - timed[0].startedAt), ms: l.ms ?? 0, bytes: l.bytes, blocking: blocking.has(l.url) }));
  return { total: loaded.length, files };
}

/** Files the page asked for that weren't there. Not its data calls: refusing one is often how they work. */
function missingFiles(loaded: Loaded[]): SiteHealth["missing"] {
  // One unread answer could be the missing one, so "none" needs all of them.
  const files = loaded.filter((l) => l.kind !== "page" && l.kind !== "data" && l.status !== null && l.status >= 400);
  if (files.length === 0 && (loaded.length === 0 || loaded.some((l) => l.status === null))) return null;
  return { total: files.length, files: files.slice(0, MAX_FILES_PER_LIST * 2).map((l) => ({ host: l.host, path: l.path, kind: l.kind, status: l.status ?? 0 })) };
}

const TEXT_TYPE = /^(?:text\/|application\/(?:javascript|json|xml|xhtml|ld\+json|manifest)|image\/svg)/i;

/** Seconds a browser may keep the file. null: the site doesn't say. */
function keepFor(headers: Record<string, string>): number | null {
  const rule = headers["cache-control"] ?? "";
  if (/\bno-(?:store|cache)\b/i.test(rule)) return 0;
  const age = /\bmax-age=(\d+)/i.exec(rule);
  if (age) return Number(age[1]);
  const expires = Date.parse(headers.expires ?? "");
  return Number.isNaN(expires) ? null : Math.max(0, (expires - Date.now()) / 1000);
}

type ShownImage = { real: number; shown: number; late: boolean; below: boolean };

function savings(loaded: Loaded[], blocking: Set<string>, images: Map<string, ShownImage[]>, isOwn: (host: string) => boolean): Saving[] {
  const ok = loaded.filter((l) => l.status !== null && l.status >= 200 && l.status < 300);
  const over = (l: Loaded, min: number) => l.bytes !== null && l.bytes > min;
  const everyUse = (l: Loaded, test: (i: ShownImage) => boolean) => {
    const uses = images.get(l.url) ?? [];
    return uses.length > 0 && uses.every(test);
  };
  const tests: Record<SavingId, (l: Loaded) => boolean> = {
    blocking: (l) => blocking.has(l.url),
    uncompressed: (l) => over(l, WORTH_COMPRESSING) && l.headers !== null && !l.headers["content-encoding"] && TEXT_TYPE.test(l.headers["content-type"] ?? ""),
    "heavy-image": (l) => l.kind === "image" && over(l, HEAVY_IMAGE),
    // Twice the width it's shown at is right for a sharp screen; beyond that nobody sees the difference.
    "oversized-image": (l) => l.kind === "image" && over(l, WORTH_RESIZING) && everyUse(l, (i) => i.shown > 0 && i.real > i.shown * 2),
    "late-image": (l) => l.kind === "image" && over(l, WORTH_RESIZING) && everyUse(l, (i) => i.below && !i.late),
    // Only the site's own: nobody can change how long another company's file is kept.
    "short-cache": (l) => ["style", "script", "image", "font"].includes(l.kind) && isOwn(l.host) && over(l, WORTH_KEEPING) && l.headers !== null && (keepFor(l.headers) ?? 0) < WEEK_SECONDS,
  };
  return SAVING_IDS.flatMap((id) => {
    const files = ok.filter(tests[id]).sort((a, b) => (b.bytes ?? 0) - (a.bytes ?? 0));
    return files.length > 0 ? { id, total: files.length, files: files.slice(0, MAX_FILES_PER_LIST).map((l) => ({ host: l.host, path: l.path, bytes: l.bytes })) } : [];
  });
}

function readBasics(value: unknown, loaded: Loaded[]): PageBasics | null {
  const b = record(value);
  if (typeof b.title !== "number") return null;
  const robots = loaded.filter((l) => l.kind === "page").map((l) => l.headers?.["x-robots-tag"] ?? "");
  return {
    titleLength: count(b.title),
    descriptionLength: count(b.description),
    headings: count(b.headings),
    language: b.language === true,
    fitsPhones: b.fitsPhones === true,
    canonical: b.canonical === true,
    sharePreview: b.sharePreview === true,
    hiddenFromSearch: b.hidden === true || robots.some((r) => /\b(?:noindex|none)\b/i.test(r)),
  };
}

function readImages(value: unknown): Map<string, ShownImage[]> {
  const byUrl = new Map<string, ShownImage[]>();
  for (const v of Array.isArray(value) ? value : []) {
    const i = record(v);
    if (typeof i.url !== "string" || typeof i.shown !== "number") continue;
    byUrl.set(i.url, [...(byUrl.get(i.url) ?? []), { real: count(i.real), shown: i.shown, late: i.late === true, below: i.below === true }]);
  }
  return byUrl;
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
  const [timing, answer, loaded] = await Promise.all([within(SPEED_WAIT_MS, () => page.evaluate(READ_SPEED)), within(PAGE_WAIT_MS, () => page.evaluate(READ_PAGE)), readRequests(finished)]);
  const isOwn = ownedBy(ownUrls.map((u) => new URL(u).hostname));
  const seen = answer ? record(answer) : null;
  const blocking = new Set((Array.isArray(seen?.blocking) ? seen.blocking : []).filter((u): u is string => typeof u === "string"));
  return {
    speed: speedNumbers(timing, loaded, warm),
    outside: outsideSources(loaded, isOwn),
    timeline: timeline(loaded, blocking),
    // Without the page's own answer the image and first-paint checks would look clean.
    savings: seen && loaded.length > 0 ? savings(loaded, blocking, readImages(seen.images), isOwn) : null,
    missing: missingFiles(loaded),
    basics: seen ? readBasics(seen.basics, loaded) : null,
    accessibility: await readAccessibility(page),
  };
}

/**
 * Opens the page once more, as an ordinary phone on a slow connection, and
 * times it. Never throws. null: it couldn't be timed.
 */
export async function visitAsPhone(browser: Browser, url: string): Promise<SpeedNumbers | null> {
  let close: () => Promise<void> = async () => undefined;
  const speed = await within(PHONE_TOTAL_MS, async () => {
    const context = await browser.newContext({ viewport: { width: PHONE.width, height: PHONE.height }, deviceScaleFactor: 2, isMobile: true, hasTouch: true, userAgent: PHONE_AGENT.replace("{version}", browser.version()) });
    close = () => context.close();
    const page = await context.newPage();
    await keepBrowserOut(page, url);
    const warm = await warmUp(page);
    const devtools = await context.newCDPSession(page);
    await devtools.send("Network.enable");
    await devtools.send("Network.emulateNetworkConditions", { offline: false, latency: PHONE.delayMs, downloadThroughput: PHONE.downloadBytesPerSecond, uploadThroughput: PHONE.uploadBytesPerSecond });
    await devtools.send("Emulation.setCPUThrottlingRate", { rate: PHONE.slowerProcessor });
    const requests = watchRequests(page);
    const response = await page.goto(url, { waitUntil: "commit", timeout: PHONE_ANSWER_MS });
    if (!response?.ok()) return null;
    const loaded = await page.waitForLoadState("load", { timeout: PHONE_LOAD_MS }).then(() => true, () => false);
    const finished = requests.filter((r) => /^https?:/.test(r.url()));
    const [timing, files] = await Promise.all([within(SPEED_WAIT_MS, () => page.evaluate(READ_SPEED)), readRequests(finished)]);
    const numbers = speedNumbers(timing, files, warm);
    // Something bigger may still have been on its way, so its time isn't known.
    return numbers && !loaded ? { ...numbers, largestPaintMs: null, mainContent: null, loadMs: null, bytes: null, unfinished: true as const } : numbers;
  });
  await within(SPEED_WAIT_MS, () => close());
  return speed;
}
