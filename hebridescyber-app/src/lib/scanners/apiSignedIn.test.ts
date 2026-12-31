import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { canDetectFromResults } from "../findingLifecycle";
import { checkApiSignedIn } from "./apiSignedIn";
import { specBaseUrl } from "./apiSpec";

const SITE = "https://api.example.com";
const KEY = { type: "header" as const, name: "Authorization", value: "Bearer good" };
type Reply = { status?: number; body?: unknown; headers?: Record<string, string> };
type Route = (signedIn: boolean, nth: number) => Reply | null;

let routes: Record<string, Route>;
let calls: Array<{ url: string; method: string; signedIn: boolean }>;

/** Refuses strangers, answers the token. */
const priv = (body: unknown = { id: 1 }, headers = {}): Route => (signedIn) => (signedIn ? { body, headers } : { status: 401 });

beforeEach(() => {
  routes = {};
  calls = [];
  vi.stubGlobal("fetch", async (input: string, init: RequestInit = {}) => {
    const signedIn = new Headers(init.headers).get("authorization") === KEY.value;
    const nth = calls.filter((c) => c.url === input && c.signedIn === signedIn).length;
    calls.push({ url: input, method: init.method ?? "GET", signedIn });
    const reply = routes[input.replace(SITE, "")]?.(signedIn, nth);
    if (reply === null) throw new Error("timeout");
    const { status = 200, body = {}, headers = {} } = reply ?? { status: 404 };
    return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
  });
});
afterEach(() => vi.unstubAllGlobals());

const op = (extra: object = {}, fields: string[] = ["id"]) => ({
  security: [{ b: [] }],
  responses: { "200": { content: { "application/json": { schema: { properties: Object.fromEntries(fields.map((f) => [f, {}])) } } } } },
  ...extra,
});
const db = (paths: object | null, extra: object = {}) => {
  const rows = paths ? [{ target_url: SITE, spec_content: { openapi: "3.0.0", paths, ...extra } }] : [];
  return { from: () => ({ select: () => ({ eq: () => ({ order: async () => ({ data: rows, error: null }) }) }) }) } as unknown as SupabaseClient;
};
const run = (paths: object | null, extra: object = {}, options = {}) => checkApiSignedIn(SITE, KEY, db(paths, extra), "owner-1", options);
const row = (r: Awaited<ReturnType<typeof run>>, path: string) => ("coverage" in r ? r.coverage?.find((c) => c.path === path) : undefined);

describe("checking an API while signed in", () => {
  it("reads each endpoint with the saved sign-in, and proves it was signed in", async () => {
    routes = { "/me": priv(), "/orders": priv() };
    const r = await run({ "/me": { get: op() }, "/orders": { get: op() } });
    expect(r).toMatchObject({ status: "completed", endpointsTested: 2, endpointsTotal: 2, findings: [], specSource: "stored" });
    expect(calls.every((c) => c.method === "GET")).toBe(true);
  });

  it("reports a sensitive field nobody documented, by name and never by value", async () => {
    routes = { "/me": priv({ id: 1, password_hash: "HUNTER2" }) };
    const r = await run({ "/me": { get: op() } });
    expect(r.findings).toEqual([expect.objectContaining({ checkId: "api-signed-in.excessive-data:/me", severity: "high", title: expect.stringContaining("(signed in)") })]);
    expect(JSON.stringify(r)).not.toMatch(/HUNTER2|Bearer good/);
  });

  it.each(["public, max-age=60", "s-maxage=300"])("reports a private answer that shared caches may keep (%s)", async (value) => {
    routes = { "/me": priv({ id: 1 }, { "cache-control": value }) };
    const r = await run({ "/me": { get: op() } });
    expect(r.findings).toEqual([expect.objectContaining({ checkId: "api-signed-in.shared-cache:/me", severity: "medium" })]);
  });

  it("says nothing about caching when the answer is public anyway, or not shared", async () => {
    routes = {
      "/open": () => ({ body: { id: 1 }, headers: { "cache-control": "public" } }),
      "/me": priv({ id: 1 }, { "cache-control": "private, max-age=60" }),
      "/zero": priv({ id: 1 }, { "cache-control": "s-maxage=0" }),
      "/never": priv({ id: 1 }, { "cache-control": "public, no-store" }),
    };
    const r = await run(Object.fromEntries(Object.keys(routes).map((p) => [p, { get: op() }])));
    expect(r.findings).toEqual([]);
    expect(r.status).toBe("completed");
  });
});

describe("never sending the sign-in anywhere else", () => {
  it.each(["@evil.example/x", ".evil.example/x", ":8443/x", "//evil.example/x"])("skips a path that leads off the site (%s)", async (path) => {
    routes = { "/me": priv() };
    const r = await run({ [path]: { get: op() }, "/me": { get: op() } });
    expect(calls.map((c) => new URL(c.url).origin).every((o) => o === SITE)).toBe(true);
    expect(row(r, path)).toMatchObject(path.startsWith("//") ? { path } : { state: "skipped" });
  });

  it("only takes an API address from the description when it is on the site", () => {
    expect(specBaseUrl({ servers: [{ url: "/v2/" }] }, SITE)).toBe(`${SITE}/v2`);
    expect(specBaseUrl({ servers: [{ url: `${SITE}/v3` }] }, SITE)).toBe(`${SITE}/v3`);
    expect(specBaseUrl({ swagger: "2.0", basePath: "/v1" }, SITE)).toBe(`${SITE}/v1`);
    for (const servers of [[{ url: "https://evil.example/v1" }], [{ url: "//evil.example" }], [{ url: "http://api.example.com" }], [{ url: "/{version}" }], [{ url: "https://api.example.com@evil.example" }], [{}], "x"]) {
      expect(specBaseUrl({ servers }, SITE)).toBe(SITE);
    }
  });

  it("doesn't follow a redirect", async () => {
    routes = { "/me": priv(), "/go": () => ({ status: 302, headers: { location: "https://evil.example" } }) };
    const r = await run({ "/me": { get: op() }, "/go": { get: op() } });
    expect(row(r, "/go")).toMatchObject({ state: "skipped" });
    expect(calls.some((c) => c.url.includes("evil"))).toBe(false);
  });

  it("won't send it unencrypted", async () => {
    const r = await checkApiSignedIn("http://api.example.com", KEY, db({ "/me": { get: op() } }), "owner-1");
    expect(r.status).toBe("error");
    expect(calls).toEqual([]);
  });
});

describe("what it leaves alone", () => {
  it("says why each endpoint wasn't read", async () => {
    routes = { "/me": priv() };
    const r = await run({
      "/me": { get: op(), post: op() },
      "/orders/{id}": { get: op() },
      "/search": { get: op({ parameters: [{ name: "q", in: "query", required: true }] }) },
      "/logout": { get: op() },
      "/billing/portal": { get: op() },
    });
    expect(calls.every((c) => c.url === `${SITE}/me`)).toBe(true);
    for (const p of ["/orders/{id}", "/search", "/logout", "/billing/portal"]) expect(row(r, p), p).toMatchObject({ state: "skipped", reason: expect.any(String) });
    expect(r).toMatchObject({ endpointsTested: 1, endpointsTotal: 6 });
  });

  it("stops at its limit and when its time is up", async () => {
    const paths = Object.fromEntries(Array.from({ length: 25 }, (_, i) => [`/p${i}`, { get: op() }]));
    routes = Object.fromEntries(Object.keys(paths).map((p) => [p, priv()]));
    expect(await run(paths)).toMatchObject({ endpointsTested: 20, incompleteChecks: expect.arrayContaining(["api-signed-in.excessive-data:/p24"]) });
    calls = [];
    const late = await run(paths, {}, { budgetMs: 0 });
    expect(late.status).toBe("partial");
    expect(calls).toEqual([]);
  });
});

describe("a sign-in that didn't hold is never a clean result", () => {
  const cleared = (r: object, checkId = "api-signed-in.excessive-data:/me") => canDetectFromResults({ extended: { apiSignedIn: r } })({ checkId });

  it("clears an old finding only when that endpoint was read while signed in", async () => {
    routes = { "/me": priv(), "/down": () => null };
    const r = await run({ "/me": { get: op() }, "/down": { get: op() } });
    expect(row(r, "/down")).toMatchObject({ state: "failed" });
    expect(cleared(r)).toBe(true);
    expect(cleared(r, "api-signed-in.excessive-data:/down")).toBe(false);
  });

  it("is an error when the site refuses it", async () => {
    routes = { "/me": () => ({ status: 401 }) };
    const r = await run({ "/me": { get: op() } });
    expect(r).toMatchObject({ status: "error", note: expect.stringMatching(/wasn't accepted/) });
    expect(cleared(r)).toBe(false);
  });

  it("is an error when it stops working part-way, and keeps what was found", async () => {
    routes = { "/me": (signedIn, nth) => (signedIn && nth === 0 ? { body: { id: 1, secret: "x" } } : { status: 401 }) };
    const r = await run({ "/me": { get: op() } });
    expect(r).toMatchObject({ status: "error", note: expect.stringMatching(/stopped/) });
    expect(r.findings).toHaveLength(1);
    expect(cleared(r)).toBe(false);
  });

  it("is only part of a check when every endpoint also answers strangers", async () => {
    routes = { "/me": () => ({ body: { id: 1 } }) };
    const r = await run({ "/me": { get: op() } });
    expect(r).toMatchObject({ status: "partial", note: expect.stringMatching(/couldn't confirm/) });
    expect(cleared(r)).toBe(false);
  });

  it("names an endpoint this account isn't allowed to open", async () => {
    routes = { "/me": priv(), "/admin": () => ({ status: 403 }) };
    const r = await run({ "/me": { get: op() }, "/admin": { get: op() } });
    expect(r.status).toBe("completed");
    expect(row(r, "/admin")).toMatchObject({ state: "skipped", reason: expect.stringMatching(/allowed/) });
    expect(cleared(r, "api-signed-in.excessive-data:/admin")).toBe(false);
  });

  it("says there was nothing to go on without an API description", async () => {
    expect(await run(null)).toMatchObject({ status: "not_configured", note: expect.stringMatching(/API description/) });
    const cookie = await checkApiSignedIn(SITE, { type: "cookie", cookieValue: "s=1" }, db(null), "owner-1");
    expect(cookie).toEqual({ status: "not_configured", findings: [] });
  });

  it("is an error when the description can't be read", async () => {
    const broken = { from: () => ({ select: () => ({ eq: () => ({ order: async () => ({ data: null, error: { message: "down" } }) }) }) }) } as unknown as SupabaseClient;
    expect((await checkApiSignedIn(SITE, KEY, broken, "owner-1")).status).toBe("error");
  });
});
