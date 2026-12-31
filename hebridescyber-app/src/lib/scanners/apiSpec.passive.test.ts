// The passive API check runs on every scan of every site, so what it sends
// matters as much as what it finds: nothing that could change data.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { MAX_COVERAGE_ROWS, checkApiSpecInjection, checkApiSpecPassive, type ApiSpecResult } from "./apiSpec";
import { canDetectFromResults } from "../findingLifecycle";

const SITE = "https://api.shop.test";
const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
type Reply = Response | Error;
let replies: Record<string, () => Reply>;
let hosts: Set<string>;
let sent: string[];

/** A database holding these specs, or one that fails. */
const db = (rows: Array<{ target_url: string; spec_content: unknown }> | null) => {
  const q: Record<string, unknown> = {};
  for (const m of ["select", "eq"]) q[m] = () => q;
  q.order = async () => (rows ? { data: rows, error: null } : { data: null, error: { message: "db down" } });
  return { from: () => q } as unknown as SupabaseClient;
};
const op = (over: Record<string, unknown> = {}) => over;
const reads = (...props: string[]) => ({ responses: { "200": { content: { "application/json": { schema: { properties: Object.fromEntries(props.map((p) => [p, {}])) } } } } } });
const spec = (paths: Record<string, unknown>) => ({ openapi: "3.0.0", paths });
const scan = (paths: Record<string, unknown>) => checkApiSpecPassive(SITE, db([{ target_url: SITE, spec_content: spec(paths) }]), "o1") as Promise<Extract<ApiSpecResult, { status: "completed" }>>;
const auth = { security: [{ key: [] }] };

beforeEach(() => {
  replies = {};
  sent = [];
  hosts = new Set();
  vi.stubGlobal("fetch", vi.fn(async (input: string | URL, init?: RequestInit) => {
    const method = init?.method ?? "GET";
    hosts.add(new URL(String(input)).host);
    const path = new URL(String(input)).pathname;
    sent.push(`${method} ${path}`);
    const reply = replies[`${method} ${path}`]?.() ?? new Response(null, { status: 404 });
    if (reply instanceof Error) throw reply;
    return reply;
  }));
});
afterEach(() => {
  vi.unstubAllGlobals();
});

/** Each of these, put straight after a site's address, names another server. */
const ELSEWHERE = ["@other.example/x", ".other.example/x", "x@other.example/x", ":80@other.example/x"];

describe("checkApiSpecPassive", () => {
  it("asks this site only, whatever a path says, and says what it left out", async () => {
    replies["GET /here"] = () => json({ id: 1 });
    const r = await scan({ "/here": { get: op(auth) }, ...Object.fromEntries(ELSEWHERE.flatMap((p) => [[p, { get: { ...auth, ...reads("id") } }], [`${p}/w`, { delete: op(auth) }]])) });
    expect([...hosts]).toEqual([new URL(SITE).host]);
    expect(r.findings.map((f) => f.checkId)).toEqual(["api-spec.auth-bypass:GET:/here"]);
    expect(r.coverage?.filter((c) => c.path !== "/here").every((c) => c.state === "skipped" && /isn't on this site/.test(c.reason ?? ""))).toBe(true);
    const could = canDetectFromResults({ extended: { apiSpecPassive: r } });
    for (const p of ELSEWHERE) expect(could({ checkId: `api-spec.auth-bypass:GET:${p}` })).toBe(false);
  });

  it("never sends a request that could change data, whatever the spec says", async () => {
    await scan({
      "/users/{id}": { get: op(auth), delete: op(auth), put: op(auth) },
      "/orders": { get: reads("id"), post: { requestBody: { required: true, content: { "application/json": { schema: { properties: { a: {} } } } } } } },
    });
    expect(sent.length).toBeGreaterThan(0);
    expect(sent.filter((r) => !/^(GET|HEAD|OPTIONS) /.test(r))).toEqual([]);
  });

  it("finds an endpoint that should ask for sign-in and doesn't", async () => {
    replies["GET /admin"] = () => json({});
    const r = await scan({ "/admin": { get: auth } });
    expect(r.findings.map((f) => f.checkId)).toEqual(["api-spec.auth-bypass:GET:/admin"]);
  });

  it("finds a sensitive field the spec doesn't mention", async () => {
    replies["GET /me"] = () => json({ id: 1, password_hash: "x" });
    const r = await scan({ "/me": { get: reads("id") } });
    expect(r.findings.map((f) => f.checkId)).toEqual(["api-spec.excessive-data:/me"]);
  });

  it("reports a method the server offers but the spec doesn't, without trying it", async () => {
    replies["GET /items"] = () => json({});
    replies["OPTIONS /items"] = () => new Response(null, { status: 204, headers: { allow: "GET, HEAD, DELETE" } });
    const r = await scan({ "/items": { get: {} } });
    expect(r.findings).toMatchObject([{ severity: "low", checkId: "api-spec.method-confusion:DELETE:/items" }]);
    expect(sent).toEqual(["GET /items", "OPTIONS /items"]);
  });

  it("says what happened to each endpoint, and keeps a broken one's findings open", async () => {
    replies["GET /ok"] = () => json({});
    replies["GET /down"] = () => new Error("timeout");
    replies["GET /broken"] = () => new Response(null, { status: 503 });
    replies["HEAD /pay"] = () => new Response(null, { status: 401 });
    replies["HEAD /login"] = () => new Response(null, { status: 405 });
    const r = await scan({ "/ok": { get: auth }, "/down": { get: auth }, "/broken": { get: {} }, "/pay": { post: auth }, "/login": { post: auth }, "/signup": { post: {} } });
    expect(r.coverage!.map((c) => [c.path, c.state])).toEqual([["/ok", "checked"], ["/down", "failed"], ["/broken", "failed"], ["/pay", "checked"], ["/login", "skipped"], ["/signup", "skipped"]]);
    expect(r.coverage!.filter((c) => c.state !== "checked").every((c) => c.reason)).toBe(true);
    expect(r).toMatchObject({ endpointsTested: 2, endpointsTotal: 6 });
    const canDetect = canDetectFromResults({ apiSpec: r });
    expect(canDetect({ checkId: "api-spec.auth-bypass:GET:/down" })).toBe(false);
    expect(canDetect({ checkId: "api-spec.auth-bypass:GET:/ok" })).toBe(true);
  });

  it("keeps a sign-in finding open when a harmless request can't answer for a write", async () => {
    replies["GET /items"] = () => json([]);
    replies["HEAD /items"] = () => new Response(null, { status: 200 });
    const r = await scan({ "/login": { post: auth }, "/items": { get: op(), post: auth } });
    expect(r.findings).toEqual([]);
    expect(r.incompleteChecks).toEqual(expect.arrayContaining(["api-spec.auth-bypass:POST:/login", "api-spec.auth-bypass:POST:/items"]));
    expect(r.coverage?.filter((c) => c.method === "POST").map((c) => c.state)).toEqual(["skipped", "skipped"]);
  });

  it("doesn't call data safe when it was turned away before seeing any", async () => {
    replies["GET /me"] = () => new Response(null, { status: 401 });
    const r = await scan({ "/me": { get: { ...auth, ...reads("id") } } });
    expect(canDetectFromResults({ apiSpec: r })({ checkId: "api-spec.excessive-data:/me" })).toBe(false);
  });

  it("asks where the description says the API starts, not at the top of the site", async () => {
    replies["GET /v2/users"] = () => json({ id: 1 });
    const row = { target_url: SITE, spec_content: { ...spec({ "/users": { get: op(auth) } }), servers: [{ url: "/v2" }] } };
    expect((await checkApiSpecPassive(SITE, db([row]), "o1")).findings.map((f) => f.checkId)).toEqual(["api-spec.auth-bypass:GET:/users"]);
    expect(new Set(sent)).toEqual(new Set(["GET /v2/users", "OPTIONS /v2/users"]));
  });

  it("marks endpoints past the limit as skipped, and bounds what it stores for a huge spec", async () => {
    const r = await scan(Object.fromEntries(Array.from({ length: 300 }, (_, i) => [`/p${i}`, { get: {} }])));
    expect(r.endpointsTested).toBe(20);
    expect(r.endpointsTotal).toBe(300);
    expect(r.coverage).toHaveLength(MAX_COVERAGE_ROWS);
    expect(r.coverage![20]).toMatchObject({ state: "skipped", reason: expect.stringContaining("up to 20") });
    expect(r.incompleteChecks!.length).toBeLessThan(10);
    expect(canDetectFromResults({ apiSpec: r })({ checkId: "api-spec.method-confusion:PUT:/p299" })).toBe(false);
  });

  it("uses this site's spec, www or not, and never another site's", async () => {
    replies["GET /mine"] = () => json({});
    const rows = [{ target_url: "https://other.test", spec_content: spec({ "/theirs": { get: {} } }) }, { target_url: "https://www.api.shop.test/", spec_content: spec({ "/mine": { get: {} } }) }];
    await checkApiSpecPassive(SITE, db(rows), "o1");
    expect(sent).toContain("GET /mine");
    sent = [];
    expect((await checkApiSpecPassive(SITE, db(rows.slice(0, 1)), "o1")).status).toBe("not_configured");
    expect((await checkApiSpecInjection(SITE, db(rows.slice(0, 1)), "o1")).status).toBe("not_configured");
    expect(sent.join()).not.toContain("/theirs");
  });

  it("is an error, not 'no spec', when the database can't be read", async () => {
    expect(await checkApiSpecPassive(SITE, db(null), "o1")).toMatchObject({ status: "error", note: expect.stringContaining("db down") });
  });
});

describe("checkApiSpecInjection", () => {
  it("tests an empty body, on the uploaded spec only", async () => {
    replies["POST /orders"] = () => new Response(null, { status: 201 });
    const paths = { "/orders": { post: { requestBody: { required: true, content: { "application/json": { schema: { properties: { a: {} } } } } } } } };
    const r = await checkApiSpecInjection(SITE, db([{ target_url: SITE, spec_content: spec(paths) }]), "o1");
    expect(r.findings.map((f) => f.checkId)).toEqual(["api-spec.schema-violation:POST:/orders"]);
  });

  const inject = (paths: Record<string, unknown>) => checkApiSpecInjection(SITE, db([{ target_url: SITE, spec_content: spec(paths) }]), "o1") as Promise<Extract<ApiSpecResult, { status: "completed" }>>;
  const q = (...names: string[]) => ({ parameters: names.map((name) => ({ name, in: "query" })) });

  it("sends nothing to another server, whatever a path or its values say", async () => {
    const body = { requestBody: { required: true, content: { "application/json": { schema: { properties: { a: {} } } } } } };
    const r = await inject(Object.fromEntries(ELSEWHERE.flatMap((p) => [[p, { get: q("a"), post: body }], [`${p}/{id}`, { get: { parameters: [{ name: "id", in: "path" }] } }]])));
    expect([...hosts]).toEqual([]);
    expect(r.findings).toEqual([]);
    const could = canDetectFromResults({ extended: { apiSpecInjection: r } });
    const p = ELSEWHERE[0];
    for (const id of [`sqli:GET:${p}:a`, `xss:GET:${p}:a`, `schema-violation:POST:${p}`, `sqli-path:GET:${p}/{id}:id`]) expect(could({ checkId: `api-spec.${id}` })).toBe(false);
  });

  it("finds a database error, and a reflected script in every parameter", async () => {
    replies["GET /find"] = () => new Response("You have an error in your SQL syntax <script>alert(1)</script>", { status: 500 });
    expect((await inject({ "/find": { get: q("a", "b") } })).findings.map((f) => f.checkId).sort()).toEqual(["a", "b"].flatMap((p) => [`api-spec.sqli:GET:/find:${p}`, `api-spec.xss:GET:/find:${p}`]).sort());
  });

  it("tests where the description says the API starts", async () => {
    replies["GET /v1/find"] = () => new Response("You have an error in your SQL syntax", { status: 500 });
    const row = { target_url: SITE, spec_content: { swagger: "2.0", basePath: "/v1", paths: { "/find": { get: q("a") } } } };
    expect((await checkApiSpecInjection(SITE, db([row]), "o1")).findings.map((f) => f.checkId)).toEqual(["api-spec.sqli:GET:/find:a"]);
  });

  it("closes nothing when the API was down, or for what is past its limits", async () => {
    replies["GET /find"] = () => new Error("timeout");
    replies["POST /orders"] = () => new Response(null, { status: 503 });
    const r = await inject({ "/find": { get: q("a", "b", "c", "d") }, "/orders": { post: { requestBody: { required: true, content: { "application/json": { schema: { properties: { a: {} } } } } } } } });
    const could = canDetectFromResults({ extended: { apiSpecInjection: r } });
    expect(["sqli:GET:/find:a", "xss:GET:/find:d", "schema-violation:POST:/orders"].map((id) => could({ checkId: `api-spec.${id}` }))).toEqual([false, false, false]);
    replies["GET /find"] = () => json({});
    expect(canDetectFromResults({ extended: { apiSpecInjection: await inject({ "/find": { get: q("a") } }) } })({ checkId: "api-spec.sqli:GET:/find:a" })).toBe(true);
  });
});
