import { existsSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { chromium, type Page, type Request } from "playwright";
import { MAX_OUTSIDE_SOURCES, collectSiteHealth, visitAsPhone, warmUp, watchRequests } from "./siteHealth";

type Sizes = { responseBodySize: number; responseHeadersSize: number };
type Answer = { status?: number; headers?: Record<string, string>; startTime?: number };
const req = (url: string, type: string, end: number, sizes: Sizes | Error, { status = 200, headers = {}, startTime = 1_000 }: Answer = {}): Request =>
  ({ url: () => url, resourceType: () => type, timing: () => ({ startTime, responseEnd: end }), response: async () => ({ status: () => status, headers: () => headers }), sizes: async () => { if (sizes instanceof Error) throw sizes; return sizes; } }) as unknown as Request;
const bytes = (n: number): Sizes => ({ responseBodySize: n - 100, responseHeadersSize: 100 });

const SPEED = { firstResponse: 120.4, firstPaint: 900, largestPaint: 1500, load: 2100 };
const AXE = { rules: 30, issues: [{ id: "image-alt", impact: "critical", help: "Images must have alternative text", helpUrl: "https://dequeuniversity.com/rules/axe/4.13/image-alt", count: 4, examples: ["img.hero"] }] };

/** Answers the speed read, the axe source, then the axe run. */
function page(answers: { speed?: unknown; axe?: unknown; page?: unknown }): Page {
  const evaluate = vi.fn(async (source: string) => {
    const answer = source.startsWith("new Promise") ? answers.speed : source.startsWith("(() => {") && source.length < 5_000 ? answers.page : source.startsWith("axe.run") ? answers.axe : undefined;
    if (answer instanceof Error) throw answer;
    return answer;
  });
  return { evaluate } as unknown as Page;
}
const collect = (requests: Request[], answers: Parameters<typeof page>[0] = { speed: SPEED, axe: AXE }, warm = true) => collectSiteHealth(page(answers), requests, ["https://shop.example.com/", "https://www.example.com/"], warm);

describe("collectSiteHealth", () => {
  it("adds up the page and the outside sources, biggest first", async () => {
    const health = await collect([
      req("https://www.example.com/", "document", 200, bytes(10_000)),
      req("https://cdn.example.com/app.js", "script", 300, bytes(20_000)),
      req("https://small.test/a.js", "script", 50, bytes(1_000)),
      req("https://big.test/a.js", "script", 400.6, bytes(90_000)),
      req("https://big.test/b.png", "image", 100, bytes(10_000)),
      req("data:image/png;base64,AAAA", "image", 1, bytes(500)),
    ]);
    expect(health.speed).toEqual({ firstResponseMs: 120, firstPaintMs: 900, largestPaintMs: 1500, loadMs: 2100, requests: 5, bytes: 131_000, layoutShift: null, blockedMs: null, mainContent: { what: "", answerMs: 120, waitMs: 0, downloadMs: 0, drawMs: 1380 } });
    expect(health.outside).toEqual({
      total: 2,
      sources: [
        { host: "big.test", requests: 2, scripts: 1, bytes: 100_000, slowestMs: 401 },
        { host: "small.test", requests: 1, scripts: 1, bytes: 1_000, slowestMs: 50 },
      ],
    });
  });

  it("says unknown, not zero, when a size or time can't be read", async () => {
    const health = await collect([req("https://www.example.com/", "document", 10, bytes(500)), req("https://x.test/a.js", "script", -1, new Error("gone"))]);
    expect(health.speed?.bytes).toBeNull();
    expect(health.outside?.sources).toEqual([{ host: "x.test", requests: 1, scripts: 1, bytes: null, slowestMs: null }]);
  });

  it("limits how many outside sources are kept, and says how many there were", async () => {
    const many = Array.from({ length: MAX_OUTSIDE_SOURCES + 5 }, (_, i) => req(`https://s${i}.test/a.js`, "script", 1, bytes(1_000 + i)));
    const { outside } = await collect(many);
    expect(outside?.sources).toHaveLength(MAX_OUTSIDE_SOURCES);
    expect(outside?.total).toBe(MAX_OUTSIDE_SOURCES + 5);
  });

  it("keeps each part apart: one that fails is not checked, never clean", async () => {
    const one = [req("https://www.example.com/", "document", 10, bytes(500))];
    const noAxe = await collect(one, { speed: SPEED, axe: new Error("page closed") });
    expect(noAxe.accessibility).toBeNull();
    expect(noAxe.speed).not.toBeNull();
    const noSpeed = await collect(one, { speed: new Error("page closed"), axe: AXE });
    expect(noSpeed.speed).toBeNull();
    expect(noSpeed.accessibility?.issues).toHaveLength(1);
    expect((await collect([])).outside).toBeNull();
  });

  it("treats what the page answers as untrusted", async () => {
    const one = [req("https://www.example.com/", "document", 10, bytes(500))];
    const odd = await collect(one, {
      speed: { firstResponse: "fast", firstPaint: -4, largestPaint: Infinity, load: 0 },
      axe: { rules: 3, issues: [{ id: "x".repeat(900), impact: "scary", help: "h".repeat(900), helpUrl: "javascript:alert(1)", count: 2, examples: ["a".repeat(900), 7] }, "nonsense"] },
    });
    expect(odd.speed).toMatchObject({ firstResponseMs: null, firstPaintMs: null, largestPaintMs: null, loadMs: null });
    const [issue, ...rest] = odd.accessibility!.issues;
    expect(rest).toEqual([]);
    expect(issue).toMatchObject({ impact: null, helpUrl: null, count: 2 });
    expect(issue.id.length + issue.help.length + issue.examples.join("").length).toBeLessThan(700);
    // No rule ran, so nothing was checked.
    expect((await collect(one, { speed: SPEED, axe: { rules: 0, issues: [] } })).accessibility).toBeNull();
  });

  it("keeps no address or typed-in value from an element's description", async () => {
    const examples = ['a[href$="reset?token=abc123"] > img', 'input[value="jo@example.com"][name="email"]', `div[title="a \\"quoted\\" secret ${"x".repeat(200)}"]`, `a[href="${"y".repeat(6_000)}"]`];
    const { accessibility } = await collect([], { speed: SPEED, axe: { rules: 3, issues: [{ ...AXE.issues[0], examples }] } });
    expect(accessibility?.issues[0].examples).toEqual(["a[href] > img", 'input[value][name="email"]', "div[title]"]);
    const long = await collect([], { speed: SPEED, axe: { rules: 3, issues: [{ ...AXE.issues[0], examples: [examples[3]] }] } });
    expect(long.accessibility?.issues[0].examples).toEqual(["a[href]"]);
  });

  it("leaves out the paint times when the browser was cold: its own start-up would count as the site's delay", async () => {
    const { speed } = await collect([req("https://www.example.com/", "document", 10, bytes(500))], undefined, false);
    expect(speed).toMatchObject({ firstResponseMs: 120, firstPaintMs: null, largestPaintMs: null, loadMs: 2100 });
    expect(await warmUp({ setContent: async () => { throw new Error("crashed"); } } as unknown as Page)).toBe(false);
  });

  it("gives up on a page that never answers", async () => {
    vi.useFakeTimers();
    try {
      const stuck = { evaluate: () => new Promise(() => undefined) } as unknown as Page;
      const pending = collectSiteHealth(stuck, [], ["https://www.example.com/"], true);
      await vi.advanceTimersByTimeAsync(60_000);
      expect(await pending).toEqual({ speed: null, accessibility: null, outside: null, timeline: null, savings: null, missing: null, basics: null });
    } finally {
      vi.useRealTimers();
    }
  });

  const BASICS = { title: 20, description: 90, headings: 1, language: true, fitsPhones: true, canonical: true, sharePreview: true, hidden: false };
  const image = (url: string, real: number, shown: number, more = {}) => ({ url, real, shown, late: false, below: false, ...more });
  const kept = { "cache-control": "max-age=31536000" };

  it("finds what holds the page up, and leaves alone what doesn't", async () => {
    const own = "https://www.example.com";
    const { savings } = await collect(
      [
        req(`${own}/`, "document", 10, bytes(20_000), { headers: { "content-type": "text/html", "content-encoding": "br" } }),
        req(`${own}/a.css?v=secret`, "stylesheet", 10, bytes(30_000), { headers: { "content-type": "text/css", ...kept } }),
        req(`${own}/hero.jpg`, "image", 10, bytes(400_000), { headers: { "content-type": "image/jpeg", ...kept } }),
        req(`${own}/footer.jpg`, "image", 10, bytes(90_000), { headers: { "content-type": "image/jpeg", "cache-control": "max-age=60" } }),
        req(`${own}/fine.jpg`, "image", 10, bytes(90_000), { headers: { "content-type": "image/jpeg", ...kept } }),
        req("https://other.test/t.js", "script", 10, bytes(9_000), { headers: { "content-type": "text/javascript", "content-encoding": "gzip" } }),
      ],
      { speed: SPEED, axe: AXE, page: { basics: BASICS, blocking: [`${own}/a.css?v=secret`], images: [image(`${own}/hero.jpg`, 4000, 400), image(`${own}/footer.jpg`, 400, 400, { below: true }), image(`${own}/fine.jpg`, 800, 400, { below: true, late: true })] } },
    );
    expect(savings?.map((s) => [s.id, s.files.map((f) => f.path)])).toEqual([
      ["blocking", ["/a.css"]],
      ["uncompressed", ["/a.css"]],
      ["heavy-image", ["/hero.jpg"]],
      ["oversized-image", ["/hero.jpg"]],
      ["late-image", ["/footer.jpg"]],
      ["short-cache", ["/footer.jpg"]],
    ]);
    expect(JSON.stringify(savings)).not.toContain("secret");
  });

  it("lists files that weren't there, but not a refused data call", async () => {
    const files = [req("https://www.example.com/", "document", 10, bytes(500)), req("https://www.example.com/gone.png?t=1", "image", 10, bytes(500), { status: 404 }), req("https://www.example.com/api/me", "fetch", 10, bytes(500), { status: 401 })];
    expect((await collect(files)).missing).toEqual({ total: 1, files: [{ host: "www.example.com", path: "/gone.png", kind: "image", status: 404 }] });
    expect((await collect(files.slice(0, 1))).missing).toEqual({ total: 0, files: [] });
    const unread = { ...files[0], response: async () => { throw new Error("gone"); } } as unknown as Request;
    expect((await collect([unread])).missing).toBeNull();
  });

  it("puts the files in the order they started, from the first", async () => {
    const { timeline } = await collect([req("https://b.test/b.js", "script", 40, bytes(500), { startTime: 1_250 }), req("https://www.example.com/", "document", 200, bytes(500)), req("https://c.test/c.js", "script", -1, bytes(500))]);
    expect(timeline).toEqual({ total: 3, files: [{ host: "www.example.com", path: "/", kind: "page", startMs: 0, ms: 200, bytes: 500, blocking: false }, { host: "b.test", path: "/b.js", kind: "script", startMs: 250, ms: 40, bytes: 500, blocking: false }] });
  });

  it("notices a page hidden from search by its headers, and says nothing when the page couldn't be read", async () => {
    const hidden = [req("https://www.example.com/", "document", 10, bytes(500), { headers: { "x-robots-tag": "noindex" } })];
    expect((await collect(hidden, { speed: SPEED, axe: AXE, page: { basics: BASICS } })).basics).toMatchObject({ hiddenFromSearch: true, titleLength: 20 });
    const unread = await collect(hidden, { speed: SPEED, axe: AXE, page: new Error("closed") });
    expect(unread.basics).toBeNull();
    expect(unread.savings).toBeNull();
  });

  it("splits the wait for the main content, never beyond the whole", async () => {
    const main = async (m: unknown) => (await collect([], { speed: { ...SPEED, shift: 0.12345, blocked: 210.4, main: m }, axe: AXE })).speed;
    expect(await main({ what: 'img[src="x?token=1"]', asked: 500, arrived: 1200 })).toMatchObject({ layoutShift: 0.123, blockedMs: 210, mainContent: { what: "img[src]", answerMs: 120, waitMs: 380, downloadMs: 700, drawMs: 300 } });
    const odd = (await main({ what: 7, asked: 9e9, arrived: "x" }))?.mainContent;
    expect(odd && odd.answerMs + odd.waitMs + odd.downloadMs + odd.drawMs).toBe(1500);
  });
});

// The scanner's own browser, on a page served here. CI installs it; without it there is nothing to run.
describe.skipIf(!existsSync(chromium.executablePath()))("faults on a real page", () => {
  let server: Server;
  let base = "";
  let visits = 0;
  beforeAll(async () => {
    // A plain picture as BMP: easy to make, and heavy.
    const [w, h] = [400, 300];
    const picture = Buffer.alloc(54 + w * h * 3, 200);
    picture.write("BM");
    picture.writeUInt32LE(picture.length, 2);
    picture.writeUInt32LE(0, 6);
    [54, 40, w, h].forEach((v, i) => picture.writeUInt32LE(v, 10 + i * 4));
    picture.writeUInt16LE(1, 26);
    picture.writeUInt16LE(24, 28);
    picture.fill(0, 30, 54);
    const html = `<!doctype html><html lang="en"><head><title>Shop</title><meta name="viewport" content="width = device-width"><meta name="robots" content="noindex"><link rel="stylesheet" href="/a.css"></head>
      <body><h1 id="top">Hello</h1><img src="/hero.bmp" width="100" height="75"><img src="/gone.png"><p>Text</p><div style="height:5000px"></div><img src="/low.bmp" width="400" height="300">
      <script>setTimeout(() => { const d = document.createElement("div"); d.style.height = "300px"; document.body.prepend(d); const end = performance.now() + 250; while (performance.now() < end); }, 300)</script></body></html>`;
    server = createServer((ask, res) => {
      const path = ask.url ?? "/";
      if (path === "/") visits++;
      if (path === "/") return res.writeHead(200, { "content-type": "text/html" }).end(html);
      if (path === "/a.css") return res.writeHead(200, { "content-type": "text/css" }).end(`/*${"x".repeat(20_000)}*/`);
      if (path.endsWith(".bmp")) return res.writeHead(200, { "content-type": "image/bmp" }).end(picture);
      return res.writeHead(404).end();
    });
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
  });
  afterAll(() => server.close());

  it("sees each fault, and times the page as a phone with one more visit", async () => {
    const browser = await chromium.launch();
    try {
      const live = await browser.newPage();
      const warm = await warmUp(live);
      const seen = watchRequests(live);
      await live.goto(base);
      await live.waitForTimeout(1_000);
      const health = await collectSiteHealth(live, seen, [base], warm);
      expect(health.basics).toEqual({ titleLength: 4, descriptionLength: 0, headings: 1, language: true, fitsPhones: true, canonical: false, sharePreview: false, hiddenFromSearch: true });
      expect(Object.fromEntries((health.savings ?? []).map((s) => [s.id, s.files.map((f) => f.path).sort()]))).toEqual({
        blocking: ["/a.css"],
        uncompressed: ["/a.css"],
        "heavy-image": ["/hero.bmp", "/low.bmp"],
        "oversized-image": ["/hero.bmp"],
        "late-image": ["/low.bmp"],
        "short-cache": ["/a.css", "/hero.bmp", "/low.bmp"],
      });
      expect(health.missing?.files.map((f) => f.path)).toContain("/gone.png");
      expect(health.speed?.layoutShift).toBeGreaterThan(0.1);
      expect(health.speed?.blockedMs).toBeGreaterThan(100);
      expect(health.speed?.mainContent?.what).not.toBe("");
      expect(health.timeline?.files[0]).toMatchObject({ path: "/", kind: "page", startMs: 0 });

      const before = visits;
      const phone = await visitAsPhone(browser, base);
      expect(visits - before).toBe(1);
      // About 740 KB at 1.6 Mbps can't arrive in under two seconds.
      expect(phone?.loadMs).toBeGreaterThan(2_000);
      expect(phone?.largestPaintMs).toBeGreaterThan(0);
      expect(browser.contexts()).toHaveLength(1);
      expect(await visitAsPhone(browser, `${base}nothing-here`)).toBeNull();
    } finally {
      await browser.close();
    }
  }, 90_000);
});

// The scanner's own browser, on a page served here. CI installs it; without it there is nothing to run.
describe.skipIf(!existsSync(chromium.executablePath()))("in a real browser", () => {
  const servers: Server[] = [];
  const serve = async (body: string, headers: Record<string, string>) => {
    const s = createServer((_, res) => res.writeHead(200, headers).end(body));
    servers.push(s);
    await new Promise<void>((done) => s.listen(0, "127.0.0.1", done));
    return (s.address() as AddressInfo).port;
  };
  let target = "";
  beforeAll(async () => {
    const script = await serve(`/*${"x".repeat(40_000)}*/`, { "content-type": "text/javascript" });
    const main = await serve(`<!doctype html><html><head><title>Shop</title></head><body><h1>Hello</h1><button></button><script src="http://127.0.0.1:${script}/a.js"></script></body></html>`, {
      "content-type": "text/html",
      "content-security-policy": "script-src http://127.0.0.1:*; require-trusted-types-for 'script'",
    });
    target = `http://localhost:${main}/`;
  });
  afterAll(() => servers.forEach((s) => s.close()));

  it("measures a page with a strict security policy, and asks for nothing more", async () => {
    const browser = await chromium.launch();
    try {
      const live = await browser.newPage();
      const warm = await warmUp(live);
      expect(warm).toBe(true);
      const seen = watchRequests(live);
      await live.goto(target);
      await live.waitForLoadState("networkidle");
      const asked: string[] = [];
      live.on("request", (r) => asked.push(r.url()));
      const health = await collectSiteHealth(live, seen, [target], warm);
      expect(asked).toEqual([]);
      expect(health.speed?.largestPaintMs).toBeGreaterThan(0);
      expect(health.accessibility?.issues.map((i) => i.id)).toEqual(expect.arrayContaining(["button-name", "html-has-lang"]));
      expect(health.outside?.sources[0]).toMatchObject({ host: "127.0.0.1", scripts: 1 });
      expect(health.outside?.sources[0].bytes).toBeGreaterThan(40_000);
    } finally {
      await browser.close();
    }
  }, 60_000);
});
