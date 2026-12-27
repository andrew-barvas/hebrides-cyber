import { existsSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { chromium, type Page, type Request } from "playwright";
import { MAX_OUTSIDE_SOURCES, collectSiteHealth, warmUp, watchRequests } from "./siteHealth";

type Sizes = { responseBodySize: number; responseHeadersSize: number };
const req = (url: string, type: string, end: number, sizes: Sizes | Error): Request =>
  ({ url: () => url, resourceType: () => type, timing: () => ({ responseEnd: end }), sizes: async () => { if (sizes instanceof Error) throw sizes; return sizes; } }) as unknown as Request;
const bytes = (n: number): Sizes => ({ responseBodySize: n - 100, responseHeadersSize: 100 });

const SPEED = { firstResponse: 120.4, firstPaint: 900, largestPaint: 1500, load: 2100 };
const AXE = { rules: 30, issues: [{ id: "image-alt", impact: "critical", help: "Images must have alternative text", helpUrl: "https://dequeuniversity.com/rules/axe/4.13/image-alt", count: 4, examples: ["img.hero"] }] };

/** Answers the speed read, the axe source, then the axe run. */
function page(answers: { speed?: unknown; axe?: unknown }): Page {
  const evaluate = vi.fn(async (source: string) => {
    const answer = source.includes("largest-contentful-paint") && !source.includes("axe-core") && source.length < 5_000 ? answers.speed : source.startsWith("axe.run") ? answers.axe : undefined;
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
    expect(health.speed).toEqual({ firstResponseMs: 120, firstPaintMs: 900, largestPaintMs: 1500, loadMs: 2100, requests: 5, bytes: 131_000 });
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
      expect(await pending).toEqual({ speed: null, accessibility: null, outside: null });
    } finally {
      vi.useRealTimers();
    }
  });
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
