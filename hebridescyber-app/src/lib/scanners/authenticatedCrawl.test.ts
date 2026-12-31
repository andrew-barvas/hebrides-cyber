// @vitest-environment node
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { describe, it, expect, vi, afterEach } from "vitest";
import { buildAuthenticatedCrawlFindings, checkAuthenticatedCrawl, landedOnLoginWall } from "./authenticatedCrawl";
import { credentialHeaders } from "./siteLogin";
import { checkAuthenticated, buildAuthenticatedFindings } from "./authenticatedCheck";
import { skipReason } from "./crawler";
import { getComplianceRefs } from "./compliance";
import { getFixDifficulty } from "./fixDifficulty";

const SECURE = {
  "strict-transport-security": "max-age=31536000",
  "content-security-policy": "default-src 'self'",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
};

type Route = { status?: number; body?: string; headers?: Record<string, string>; location?: string };
type Seen = { url: string; cookie: string | null; authorization: string | null };

/** A fixture site whose app pages answer only when the request carries the cookie "sid=ok". */
function stubApp(routes: Record<string, Route>, opts: { requireCookie?: boolean } = { requireCookie: true }) {
  const seen: Seen[] = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      const h = new Headers(init?.headers);
      seen.push({ url: url.href, cookie: h.get("cookie"), authorization: h.get("authorization") });
      const route = routes[url.pathname];
      if (!route) return new Response("nope", { status: 404, headers: { "content-type": "text/html" } });
      const allowed = !opts.requireCookie || url.pathname === "/robots.txt" || url.pathname === "/login" || h.get("cookie") === "sid=ok";
      if (!allowed) return new Response("", { status: 302, headers: { location: "/login" } });
      return new Response(route.body ?? "", {
        status: route.status ?? 200,
        headers: { "content-type": url.pathname === "/robots.txt" ? "text/plain" : "text/html", ...(route.headers ?? {}), ...(route.location ? { location: route.location } : {}) },
      });
    })
  );
  return seen;
}

const page = (body: string, headers: Record<string, string> = SECURE) => ({ body: `<html><head><title>T</title></head><body>${body}</body></html>`, headers });

afterEach(() => vi.unstubAllGlobals());

describe("credentialHeaders", () => {
  it("builds a Cookie or Basic Authorization header", () => {
    expect(credentialHeaders({ type: "cookie", cookieValue: "sid=ok" })).toEqual({ Cookie: "sid=ok" });
    expect(credentialHeaders({ type: "basic", username: "a", password: "b" })).toEqual({ Authorization: "Basic YTpi" });
  });
});

describe("landedOnLoginWall", () => {
  it("is true only when the start request ended on a login path it did not ask for", () => {
    expect(landedOnLoginWall("https://x.test/app", "https://x.test/login")).toBe(true);
    expect(landedOnLoginWall("https://x.test/app", "https://x.test/app")).toBe(false);
    expect(landedOnLoginWall("https://x.test/login", "https://x.test/login")).toBe(false);
    expect(landedOnLoginWall("https://x.test/app", "https://x.test/dashboard")).toBe(false);
  });
});

describe("signed-in link rules", () => {
  it("skips spend/account-state links only when signed in", () => {
    const url = new URL("https://x.test/account/billing");
    expect(skipReason(url)).toBeNull();
    expect(skipReason(url, true)).toBe("action link");
    expect(skipReason(new URL("https://x.test/account/profile"), true)).toBeNull();
  });
});

describe("checkAuthenticatedCrawl", () => {
  const site = {
    "/robots.txt": { body: "User-agent: *\nAllow: /" },
    "/app": page('<a href="/app/settings">s</a><a href="/app/billing">b</a><a href="/logout">out</a>'),
    "/app/settings": page('<form action="http://x.test/save"><input type="password"></form>', { ...SECURE, "set-cookie": "sess=1; Path=/" }),
    "/app/billing": page("secret"),
    "/logout": page("bye"),
    "/login": page("login"),
  };

  it("crawls signed-in pages, sending the credential but never visiting action links", async () => {
    const seen = stubApp(site);
    const crawl = await checkAuthenticatedCrawl("https://x.test/app", { type: "cookie", cookieValue: "sid=ok" });
    expect(crawl.status === "checked" || crawl.status === "partial").toBe(true);
    const visited = seen.map((s) => new URL(s.url).pathname);
    expect(visited).toContain("/app/settings");
    expect(visited).not.toContain("/app/billing");
    expect(visited).not.toContain("/logout");
    // robots.txt and sitemaps were read without the cookie, and so was one page, to see whether a stranger is refused.
    const bare = seen.filter((s) => s.cookie === null).map((s) => new URL(s.url).pathname);
    expect(bare.filter((p) => !/robots\.txt|sitemap/.test(p))).toEqual(["/app"]);
  });

  it("is an error, not a clean result, when the credential is not accepted", async () => {
    stubApp(site);
    const crawl = await checkAuthenticatedCrawl("https://x.test/app", { type: "cookie", cookieValue: "sid=expired" });
    expect(crawl).toMatchObject({ status: "error" });
    expect((crawl as { note: string }).note).toMatch(/not accepted/);
  });

  it("reports an unreachable start page as an error", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("down"); }));
    const crawl = await checkAuthenticatedCrawl("https://x.test/app", { type: "basic", username: "u", password: "p" });
    expect(crawl).toMatchObject({ status: "error" });
    expect((crawl as { note: string }).note).toMatch(/Signed-in crawl could not run/);
  });

  it("namespaces findings as crawl.auth.* and includes the start page", async () => {
    stubApp(site);
    const crawl = await checkAuthenticatedCrawl("https://x.test/app", { type: "cookie", cookieValue: "sid=ok" });
    const findings = buildAuthenticatedCrawlFindings(crawl);
    const form = findings.find((f) => f.checkId?.startsWith("crawl.auth.insecure-form:"));
    expect(form).toBeDefined();
    expect(form!.title).toMatch(/\(signed in\)$/);
    expect(findings.every((f) => f.checkId?.startsWith("crawl.auth."))).toBe(true);
    // Compliance and fix-difficulty resolve through the crawl.* mapping.
    expect(getComplianceRefs(form!.checkId).length).toBeGreaterThan(0);
    expect(getFixDifficulty(form!.checkId)).toBe("easy");
  });

  it("finds a problem on the start page itself, which the anonymous suite never saw", async () => {
    stubApp({ ...site, "/app": page('<img src="http://x.test/a.png">') });
    const crawl = await checkAuthenticatedCrawl("https://x.test/app", { type: "cookie", cookieValue: "sid=ok" });
    expect(buildAuthenticatedCrawlFindings(crawl).some((f) => f.checkId === "crawl.auth.mixed-content:/app")).toBe(true);
  });

  it("returns nothing for a crawl that did not run", () => {
    expect(buildAuthenticatedCrawlFindings(undefined)).toEqual([]);
    expect(buildAuthenticatedCrawlFindings({ status: "error", note: "x" })).toEqual([]);
  });
});

describe("whether we were signed in, and still are", () => {
  const COOKIE = { type: "cookie", cookieValue: "sid=ok" } as const;
  type Visitor = { path: string; signedIn: boolean };
  /** A site that answers each visitor itself. `lastsFor`: signed-in requests before it ends the session. */
  function stubSite(answer: (v: Visitor) => Response, lastsFor = Infinity) {
    const seen: Visitor[] = [];
    let used = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL, init?: RequestInit) => {
        const path = new URL(String(input)).pathname;
        if (path === "/robots.txt") return new Response("User-agent: *\nAllow: /", { headers: { "content-type": "text/plain" } });
        if (path === "/sitemap.xml") return new Response("", { status: 404 });
        const v = { path, signedIn: new Headers(init?.headers).get("cookie") === "sid=ok" && ++used <= lastsFor };
        seen.push(v);
        return answer(v);
      })
    );
    return seen;
  }
  const html = (body: string, status = 200) => new Response(`<html><title>T</title><body>${body}</body></html>`, { status, headers: { "content-type": "text/html", ...SECURE } });
  const to = (location: string) => new Response("", { status: 302, headers: { location } });
  const FORM = '<form action="/session" method="post"><input type="password" name="p"></form>';
  const LINKS = '<a href="/a">a</a><a href="/b">b</a>';
  const run = () => checkAuthenticatedCrawl("https://x.test/", COOKIE, { maxPages: 6 });
  const LOST = { status: "error", note: expect.stringContaining("stopped accepting the saved credential part-way") };

  it.each([
    ["sends strangers to its login page", (v: Visitor) => (v.path === "/login" ? html(FORM) : v.signedIn ? html(LINKS) : to("/login"))],
    ["refuses strangers", (v: Visitor) => (v.signedIn ? html(LINKS) : html("no", 401))],
    ["hides its pages from strangers", (v: Visitor) => (v.signedIn ? html(LINKS) : html("no", 404))],
    ["sends strangers to a sign-in site elsewhere", (v: Visitor) => (v.signedIn ? html(LINKS) : to("https://id.example/authorize"))],
    ["shows strangers a sign-in form at the same address", (v: Visitor) => html(v.signedIn ? LINKS : FORM)],
    ["shows only signed-in people a way to sign out", (v: Visitor) => html(v.signedIn ? `${LINKS}<form action="/users/sign_out"></form>` : LINKS)],
  ])("on a site that %s: clean while the session lasts, an error once it's lost", async (_n, answer) => {
    stubSite(answer);
    expect((await run()).status).toBe("checked");
    // Start page, then /a; signed out from then on.
    stubSite(answer, 2);
    expect(await run()).toMatchObject(LOST);
  });

  it("finds its proof on another page when the start page is public", async () => {
    const answer = (v: Visitor) => (v.path === "/" || v.path === "/a" ? html(LINKS) : v.path === "/b" && v.signedIn ? html("private") : html("no", 403));
    stubSite(answer);
    expect((await run()).status).toBe("checked");
    stubSite(answer, 3);
    expect(await run()).toMatchObject(LOST);
  });

  it("is never clean when every page looks the same to a stranger", async () => {
    const seen = stubSite((v) => html(`${LINKS}<a href="/${v.path.length}x">more</a>`));
    const crawl = await run();
    expect(crawl).toMatchObject({ status: "partial", note: expect.stringContaining("couldn't confirm") });
    // It stays light: no more than five pages are asked for again.
    expect(seen.filter((v) => !v.signedIn).length).toBeLessThanOrEqual(5);
  });

  it("is an error when the start page only shows its sign-in form", async () => {
    stubSite(() => html(FORM));
    expect(await run()).toMatchObject({ status: "error", note: expect.stringContaining("not accepted") });
  });

  it("is an error when the start page sends us to sign in somewhere else", async () => {
    stubSite(() => to("https://id.example/authorize"));
    expect(await run()).toMatchObject({ status: "error", note: expect.stringContaining("not accepted") });
  });

  it("is partial when the last look gets no answer", async () => {
    let own = 0;
    stubSite((v) => (!v.signedIn ? html("no", 401) : ++own > 3 ? html("busy", 503) : html(LINKS)));
    expect(await run()).toMatchObject({ status: "partial", note: expect.stringContaining("couldn't confirm") });
  });

  it("keeps the reason a crawl was already partial", async () => {
    stubSite((v) => (v.signedIn ? html(LINKS) : html("no", 401)));
    expect(await checkAuthenticatedCrawl("https://x.test/", COOKIE, { maxPages: 1 })).toMatchObject({ status: "partial", note: expect.stringContaining("limit") });
    stubSite(() => html(LINKS));
    expect(await checkAuthenticatedCrawl("https://x.test/", COOKIE, { maxPages: 1 })).toMatchObject({ status: "partial", note: expect.stringMatching(/limit.*couldn't confirm/) });
  });

  it("notices on a real server that ends the session half-way", async () => {
    let used = 0;
    let lastsFor = Infinity;
    const server = createServer((req, res) => {
      if (req.url === "/robots.txt" || req.url === "/sitemap.xml") return void res.writeHead(404).end();
      if (req.url === "/login") return void res.writeHead(200, { "content-type": "text/html" }).end(FORM);
      if (req.headers.cookie !== "sid=ok" || ++used > lastsFor) return void res.writeHead(302, { location: "/login" }).end();
      res.writeHead(200, { "content-type": "text/html" }).end(LINKS);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const site = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
    try {
      // The header check's request, then the crawl's three pages and its last look.
      expect(await checkAuthenticated(site, COOKIE)).toMatchObject({ status: "checked", crawl: { status: "checked" } });
      used = 0;
      lastsFor = 3;
      expect(await checkAuthenticated(site, COOKIE)).toMatchObject({ status: "checked", crawl: LOST });
      used = lastsFor;
      expect(await checkAuthenticated(site, COOKIE)).toMatchObject({ status: "error", note: expect.stringContaining("not accepted") });
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  it("doesn't read the login page's headers as the signed-in page's", async () => {
    for (const refuse of [() => html("no", 401), () => html("no", 403)]) {
      stubSite(refuse);
      expect(await checkAuthenticated("https://x.test/", COOKIE)).toMatchObject({ status: "error", note: expect.stringContaining("not accepted") });
    }
    for (const landed of ["https://x.test/login", "https://id.example/authorize"]) {
      vi.stubGlobal("fetch", vi.fn(async () => Object.defineProperty(html(FORM), "url", { value: landed })));
      expect(await checkAuthenticated("https://x.test/", COOKIE)).toMatchObject({ status: "error", note: expect.stringContaining("not accepted") });
    }
  });
});

describe("checkAuthenticated with the signed-in crawl", () => {
  it("is not_applicable without a credential", async () => {
    expect((await checkAuthenticated("https://x.test/app", null)).status).toBe("not_applicable");
  });

  it("attaches the crawl and turns its findings into signed-in findings", async () => {
    stubApp({
      "/robots.txt": { body: "User-agent: *\nAllow: /" },
      "/app": page('<a href="/app/p">p</a>'),
      "/app/p": page('<form action="http://x.test/save"><input type="password"></form>'),
    });
    const result = await checkAuthenticated("https://x.test/app", { type: "cookie", cookieValue: "sid=ok" });
    expect(result.status).toBe("checked");
    const findings = buildAuthenticatedFindings(result);
    expect(findings.some((f) => f.checkId?.startsWith("crawl.auth.insecure-form:"))).toBe(true);
  });

  it("is an error when the page can't be fetched", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("down"); }));
    expect((await checkAuthenticated("https://x.test/app", { type: "cookie", cookieValue: "c" })).status).toBe("error");
  });
});

describe("buildAuthenticatedFindings (header analysis on the signed-in page)", () => {
  it("reports missing headers, absent CSP, insecure session cookies and a CORS wildcard", async () => {
    stubApp(
      { "/robots.txt": { body: "User-agent: *\nDisallow: /" }, "/app": { body: "<html><title>T</title></html>", headers: { "set-cookie": "sid=1; Path=/", "access-control-allow-origin": "*" } } },
      { requireCookie: false }
    );
    const result = await checkAuthenticated("https://x.test/app", { type: "basic", username: "u", password: "p" });
    const ids = buildAuthenticatedFindings(result).map((f) => f.checkId);
    expect(ids).toEqual(expect.arrayContaining(["auth-check.missing-headers", "auth-check.csp-absent", "auth-check.session-cookie-insecure:sid", "auth-check.cors-wildcard"]));
  });

  it("reports nothing for a result that did not run", () => {
    expect(buildAuthenticatedFindings({ status: "not_applicable", note: "x" })).toEqual([]);
  });
});

describe("buildAuthenticatedFindings on a well-configured signed-in page", () => {
  it("has no header, cookie or CORS findings", async () => {
    stubApp(
      { "/robots.txt": { body: "User-agent: *\nDisallow: /" }, "/app": page("ok", { ...SECURE, "permissions-policy": "geolocation=()", "cross-origin-embedder-policy": "require-corp", "cross-origin-opener-policy": "same-origin", "cross-origin-resource-policy": "same-origin", "cache-control": "no-store", "set-cookie": "sid=1; Path=/; Secure; HttpOnly; SameSite=Strict" }) },
      { requireCookie: false }
    );
    const result = await checkAuthenticated("https://x.test/app", { type: "basic", username: "u", password: "p" });
    expect(buildAuthenticatedFindings(result).filter((f) => !f.checkId?.startsWith("crawl.auth."))).toEqual([]);
  });
});
