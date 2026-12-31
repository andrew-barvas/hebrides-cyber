// A saved sign-in goes to the customer's own site, encrypted, and nowhere else.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { checkAuthenticated } from "./authenticatedCheck";
import { checkAuthenticatedCrawl } from "./authenticatedCrawl";
import type { AuthCredential } from "./siteLogin";

const SITE = "https://app.example.com";
const KINDS: Array<[string, AuthCredential]> = [
  ["cookie", { type: "cookie", cookieValue: "sid=SECRET" }],
  ["password", { type: "basic", username: "u", password: "SECRET" }],
  ["key", { type: "header", name: "X-API-Key", value: "SECRET" }],
];

let sentTo: string[];
let answer: (url: URL) => { status?: number; location?: string; html?: string };
const page = (html = "<html><body><a href='/logout'>Sign out</a></body></html>") => ({ html });

beforeEach(() => {
  sentTo = [];
  vi.stubGlobal("fetch", async (input: string, init: RequestInit = {}) => {
    let url = new URL(input);
    const headers = new Headers(init.headers);
    for (let hop = 0; hop < 10; hop++) {
      if (["cookie", "authorization", "x-api-key"].some((h) => headers.has(h))) sentTo.push(url.origin);
      const { status = 200, location, html } = answer(url);
      if (location && init.redirect !== "manual") {
        const next = new URL(location, url);
        // What fetch really does: only these are dropped when a redirect leaves the origin.
        if (next.origin !== url.origin) for (const h of ["cookie", "authorization"]) headers.delete(h);
        url = next;
        continue;
      }
      const res = new Response(html ?? null, { status, headers: { "content-type": "text/html", ...(location ? { location } : {}) } });
      Object.defineProperty(res, "url", { value: url.href });
      return res;
    }
    throw new Error("loop");
  });
});
afterEach(() => vi.unstubAllGlobals());

describe.each(KINDS)("a saved %s", (_kind, credential) => {
  it("isn't sent to a site the start page redirects to", async () => {
    answer = (url) => (url.origin === SITE ? { status: 302, location: "https://other.example/x" } : page());
    expect((await checkAuthenticated(SITE, credential)).status).toBe("error");
    expect(new Set(sentTo)).toEqual(new Set([SITE]));
  });

  it("isn't sent unencrypted, by a redirect or a link", async () => {
    answer = (url) => (url.pathname === "/" ? page(`<a href="http://app.example.com/plain">a</a><a href="/hop">b</a><a href="/logout">Sign out</a>`) : url.pathname === "/hop" ? { status: 302, location: "http://app.example.com/hopped" } : page());
    await checkAuthenticated(SITE, credential);
    await checkAuthenticatedCrawl(SITE, credential, { maxPages: 6 });
    expect(sentTo.length).toBeGreaterThan(3);
    expect(new Set(sentTo)).toEqual(new Set([SITE]));
  });

  it("still follows a redirect within the site", async () => {
    answer = (url) => (url.pathname === "/" ? { status: 302, location: "/home" } : page());
    expect((await checkAuthenticated(SITE, credential)).status).toBe("checked");
  });
});

it("leaves an API's address to the API check, instead of calling it a page", async () => {
  vi.stubGlobal("fetch", async () => new Response("{}", { status: 404, headers: { "content-type": "application/json" } }));
  expect(await checkAuthenticated(SITE, { type: "header", name: "Authorization", value: "Bearer t" })).toMatchObject({ status: "not_applicable" });
});
