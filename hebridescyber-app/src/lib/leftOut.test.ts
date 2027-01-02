// @vitest-environment node
// The customer's list of pages never to visit. The fetch tests use a real local
// server, which says what was really asked for.
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { checkGaps } from "./checkGaps";
import { canDetectFromResults } from "./findingLifecycle";
import { currentLeftOutPattern, isLeftOut, keepBrowserOut, leavingOut, LeftOutError, loadLeftOut } from "./leftOut";
import { leftOutPattern, leftOutProblem, MAX_LEFT_OUT, matchesLeftOut, tidyLeftOut } from "./leftOutPaths";
import { KEEPS_TO_LEFT_OUT, notRunForLeftOut, PASSIVE_TOOLS, resolveToolConfig } from "./scanProfiles";
import { checkCrawl, skipReason } from "./scanners/crawler";
import { memoryDb } from "./threatWatch/testDb";
import { buildKatanaArgs } from "@/worker/tools/katana";
import { runZap } from "@/worker/tools/zap";

const CASES: [string, string, boolean][] = [
  ["/admin", "/admin", true],
  ["/admin", "/admin/", true],
  ["/admin", "/admin/users?id=1", true],
  ["/admin", "/admin?tab=2", true],
  ["/admin", "/administration", false],
  ["/admin", "/en/admin", false],
  ["/admin/", "/admin", true],
  ["/admin", "/ADMIN/x", true],
  ["/admin", "//admin", true],
  ["/basket/*/remove", "/basket/12/remove", true],
  ["/basket/*/remove", "/basket/12/view", false],
  ["/shop*", "/shopping", true],
  ["*/delete", "/a/b/delete", true],
  ["/a.b", "/a.b", true],
  ["/a.b", "/axb", false],
  ["/x,y", "/x,y", true],
];

describe("which pages an entry covers", () => {
  it.each(CASES)("%s and %s: %s", (entry, path, covered) => {
    expect(matchesLeftOut([entry], path)).toBe(covered);
    expect(matchesLeftOut([entry], `https://shop.test${path}`)).toBe(covered);
    // ZAP and katana get the same list as one pattern. Java and Go read (?i) as JavaScript's "i".
    const pattern = leftOutPattern("www.shop.test", [entry]);
    expect(new RegExp(pattern.replace("(?i)", ""), "i").test(`https://shop.test:8443${path}`)).toBe(covered);
    expect(pattern).not.toContain(",");
  });

  it("sees through encoding and dot segments, which a server would", () => {
    expect(matchesLeftOut(["/admin"], "https://shop.test/%61dmin")).toBe(true);
    expect(matchesLeftOut(["/admin"], "https://shop.test/x/../admin")).toBe(true);
  });

  it("covers only this site", () => {
    const pattern = new RegExp(leftOutPattern("shop.test", ["/admin"]).replace("(?i)", ""), "i");
    expect(["https://www.shop.test/admin", "https://shopxtest/admin", "https://other.test/admin", "https://other.test/?u=https://shop.test/admin"].map((u) => pattern.test(u))).toEqual([true, false, false, false]);
  });

  it("covers more, never less, when a row written by hand holds too many *", () => {
    expect(matchesLeftOut(["/a*b*c*d*e*f*g"], "/a1b1c1d1e1f1zzz")).toBe(true);
  });
});

describe("what can be saved", () => {
  it("tidies what people paste", () => {
    expect(["admin", " /a//b ", "https://shop.test/admin/x", "**/delete"].map(tidyLeftOut)).toEqual(["/admin", "/a/b", "/admin/x", "*/delete"]);
  });
  it.each([
    [["/"], "whole site"],
    [["/*"], "whole site"],
    [["/a?b=1"], "before that"],
    [["/a b"], "can't have"],
    [["/é"], "can't have"],
    [[`/${"a".repeat(200)}`], "too long"],
    [["/a*b*c*d*e*f*"], "too many *"],
    [Array.from({ length: MAX_LEFT_OUT + 1 }, (_, i) => `/p${i}`), "more than 50"],
    [["/app"], "itself"],
  ])("refuses %j", (paths, why) => {
    expect(leftOutProblem(paths as string[], ["https://shop.test/app/home"])).toContain(why);
  });
  it("accepts ordinary entries", () => {
    expect(leftOutProblem(["/admin", "/basket/*/remove", "*/delete"], ["https://shop.test/"])).toBeNull();
  });
});

describe("a scan held to the list", () => {
  let server: Server;
  let site: string;
  let asked: string[] = [];
  const PAGES: Record<string, string> = { "/": '<a href="/about">a</a><a href="/admin/users">b</a><a href="/go">c</a>', "/about": "About", "/admin/users": "secret" };
  beforeAll(async () => {
    server = createServer((req, res) => {
      asked.push(req.url ?? "");
      if (req.url === "/go") return void res.writeHead(302, { location: "/admin/users" }).end();
      const body = PAGES[req.url ?? ""];
      res.writeHead(body ? 200 : 404, { "content-type": "text/html" }).end(body ?? "no");
    });
    await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
    site = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(() => void server.close());
  beforeEach(() => void (asked = []));
  afterEach(() => vi.unstubAllGlobals());
  const held = <T>(fn: () => Promise<T>) => leavingOut({ host: "127.0.0.1", paths: ["/admin"] }, fn);

  it("never sends a request for a listed page, asked for outright or by a redirect", async () => {
    await held(async () => {
      await expect(fetch(`${site}/admin/users`)).rejects.toThrow(LeftOutError);
      await expect(fetch(new Request(`${site}/admin/users`))).rejects.toThrow(LeftOutError);
      await expect(fetch(`${site}/go`)).rejects.toThrow(LeftOutError);
      expect(await (await fetch(`${site}/about`)).text()).toBe("About");
    });
    expect(asked).toEqual(["/go", "/about"]);
  });

  it("puts fetch back afterwards, and changes nothing without a list", async () => {
    const before = globalThis.fetch;
    await expect(held(() => Promise.reject(new Error("the scan failed")))).rejects.toThrow("the scan failed");
    expect(globalThis.fetch).toBe(before);
    await leavingOut(null, async () => {
      expect(globalThis.fetch).toBe(before);
      expect(isLeftOut(new URL(`${site}/admin`))).toBe(false);
      expect(currentLeftOutPattern()).toBeNull();
    });
  });

  it("leaves the same path on another site alone", async () => {
    await leavingOut({ host: "shop.test", paths: ["/admin"] }, async () => {
      expect(isLeftOut(new URL("https://elsewhere.test/admin"))).toBe(false);
      expect(isLeftOut(new URL("https://www.shop.test/admin"))).toBe(true);
    });
  });

  it("crawls round the listed pages", async () => {
    const crawl = await held(async () => {
      expect(skipReason(new URL(`${site}/admin/users`))).toBe("never to be visited");
      return checkCrawl(`${site}/`);
    });
    expect(asked).toContain("/about");
    expect(asked.filter((p) => p.startsWith("/admin"))).toEqual([]);
    expect(crawl.status).not.toBe("error");
  });

  it("keeps a browser from loading one, and refuses a first page that leads to one", async () => {
    const route = vi.fn();
    await held(async () => {
      await keepBrowserOut({ route }, `${site}/`);
      await expect(keepBrowserOut({ route }, `${site}/go`)).rejects.toThrow(LeftOutError);
    });
    expect(route).toHaveBeenCalledTimes(1);
    const [matches, handler] = route.mock.calls[0];
    // The browser calls back from outside the scan's own context.
    expect([matches(new URL(`${site}/admin/x`)), matches(new URL(`${site}/about`))]).toEqual([true, false]);
    const abort = vi.fn();
    handler({ abort });
    expect(abort).toHaveBeenCalled();
    await keepBrowserOut({ route }, `${site}/`);
    expect(route).toHaveBeenCalledTimes(1);
  });

  it("gives ZAP the list before its spider starts", async () => {
    vi.stubEnv("ZAP_API_URL", "http://zap.test");
    vi.stubEnv("ZAP_API_KEY", "k");
    const calls: string[] = [];
    vi.stubGlobal("fetch", async (url: string | URL, init?: { body?: string }) => {
      const path = new URL(String(url)).pathname;
      calls.push(`${path} ${new URLSearchParams(init?.body ?? "").get("regex") ?? ""}`.trim());
      return Response.json(path.includes("/view/status/") ? { status: "100" } : path.includes("recordsToScan") ? { recordsToScan: "0" } : { scan: "1", alerts: [] });
    });
    await held(async () => {
      expect((await runZap("http://127.0.0.1/", { passiveOnly: true })).status).toBe("completed");
      expect(calls.slice(0, 3)).toEqual(["/JSON/spider/action/clearExcludedFromScan/", `/JSON/spider/action/excludeFromScan/ ${currentLeftOutPattern()}`, "/JSON/spider/action/scan/"]);
    });
    vi.unstubAllEnvs();
  });

  it("gives katana the list and stops it following redirects", () => {
    expect(buildKatanaArgs("https://shop.test/", "PATTERN").join(" ")).toContain("-cos PATTERN -dr");
    expect(buildKatanaArgs("https://shop.test/")).not.toContain("-dr");
  });
});

describe("the tools that can't keep to a list", () => {
  it("names the ones a full scan leaves out", () => {
    expect(notRunForLeftOut(resolveToolConfig("full", {}))).toEqual(["nuclei", "gospider"]);
    expect([...PASSIVE_TOOLS].filter((t) => !KEEPS_TO_LEFT_OUT.has(t)).sort()).toEqual(["gospider", "nuclei", "photon"]);
  });
  it("says so in the report", () => {
    expect(checkGaps({ leftOut: { status: "checked", paths: ["/admin"], notRun: ["nuclei"] } })).toEqual([{ key: "left-out.nuclei", name: "Known-flaw templates", status: "left_out" }]);
  });
});

describe("findings on a listed page", () => {
  const sees = canDetectFromResults({ exposure: { status: "checked" }, crawl: { status: "checked" }, leftOut: { status: "checked", paths: ["/admin"], notRun: [] } });
  it("aren't called fixed, because nobody looked", () => {
    expect(sees({ checkId: "exposure.exposed-file:/admin/.env" })).toBe(false);
    expect(sees({ checkId: "crawl.insecure-form:/admin/login" })).toBe(false);
  });
  it("and the rest still can be", () => {
    expect(sees({ checkId: "exposure.exposed-file:/.env" })).toBe(true);
    expect(sees({ checkId: "tls.no-https" })).toBe(true);
  });
});

describe("reading the list", () => {
  const rows = [
    { id: "1", owner: "o1", target_url: "https://shop.test/", never_visit: ["/admin"], never_visit_since: "2026-12-01T00:00:00Z" },
    { id: "2", owner: "o1", target_url: "https://www.shop.test/app", never_visit: ["/admin", "/pay"], never_visit_since: "2027-01-01T00:00:00Z" },
    { id: "3", owner: "o1", target_url: "https://other.test/", never_visit: ["/other"] },
    { id: "4", owner: "o2", target_url: "https://shop.test/", never_visit: ["/theirs"] },
  ];
  it("joins every list the account keeps for the same host", async () => {
    expect(await loadLeftOut(memoryDb({ monitored_targets: rows }).client, "o1", "https://shop.test/new")).toEqual({ ok: true, leftOut: { host: "shop.test", paths: ["/admin", "/pay"], since: "2027-01-01T00:00:00Z" } });
    expect(await loadLeftOut(memoryDb({ monitored_targets: [] }).client, "o1", "https://shop.test/")).toEqual({ ok: true, leftOut: null });
  });
  it("is an error when it can't be read, and no list before the migration", async () => {
    const failing = (code: string) => {
      const answer = Promise.resolve({ data: null, error: { code, message: "no" } });
      const q: Record<string, unknown> = { then: answer.then.bind(answer) };
      for (const k of ["select", "eq", "order", "limit", "range", "gt"]) q[k] = () => q;
      return { from: () => q } as never;
    };
    expect(await loadLeftOut(failing("57014"), "o1", "https://shop.test/")).toEqual({ ok: false, error: "no" });
    expect(await loadLeftOut(failing("42703"), "o1", "https://shop.test/")).toEqual({ ok: true, leftOut: null });
  });
});

describe("a finding whose id doesn't say which page it was on", () => {
  const sees = (since: string | null) => canDetectFromResults({ leftOut: { status: "checked", paths: ["/admin"], notRun: [], since }, tls: { status: "checked" }, crawl: { status: "checked" } });
  const gap = { checkId: "crawl.header-gap:x-frame-options" };
  it("isn't fixed just because we stopped visiting where it was", () => {
    expect(sees("2027-01-01T00:00:00Z")({ ...gap, lastSeenAt: "2026-12-31T00:00:00Z" })).toBe(false);
    expect(sees("2027-01-01T00:00:00Z")(gap)).toBe(false);
    expect(sees(null)({ ...gap, lastSeenAt: "2026-12-31T00:00:00Z" })).toBe(false);
  });
  it("can be fixed once a scan that kept to the list has seen it", () => {
    expect(sees("2027-01-01T00:00:00Z")({ ...gap, lastSeenAt: "2027-01-01T04:00:00Z" })).toBe(true);
  });
  it("can be fixed as usual when it isn't about a page", () => {
    expect(sees("2027-01-01T00:00:00Z")({ checkId: "tls.weak-protocol", lastSeenAt: "2026-12-31T00:00:00Z" })).toBe(true);
  });
});
