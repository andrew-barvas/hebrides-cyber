import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { sealSecrets } from "../credentialEncryption";
import { credentialHeaders, headerNameProblem, readSavedLogin, requestToken, signInToSite, tokenExpiry, type OAuthClient } from "./siteLogin";

const fetchMock = vi.fn();
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const jwt = (claims: object) => `${Buffer.from('{"alg":"HS256"}').toString("base64url")}.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.sig`;
const client: OAuthClient = { type: "oauth2", tokenUrl: "https://login.example.com/token", clientId: "scan:ner", clientSecret: "s3 cret", scope: "read:all", audience: null, clientAuth: "basic" };
const NOW = new Date("2027-01-10T12:00:00Z");

beforeEach(() => {
  vi.stubEnv("CREDENTIALS_ENC_KEY", Buffer.alloc(32, 7).toString("base64"));
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("the headers a sign-in sends", () => {
  it("covers each kind", () => {
    expect(credentialHeaders({ type: "cookie", cookieValue: "sid=1" })).toEqual({ Cookie: "sid=1" });
    expect(credentialHeaders({ type: "basic", username: "a", password: "b" })).toEqual({ Authorization: "Basic YTpi" });
    expect(credentialHeaders({ type: "header", name: "X-API-Key", value: "k1" })).toEqual({ "X-API-Key": "k1" });
  });

  it.each(["Host", "cookie", "Content-Length", "Transfer-Encoding", "Connection", "bad name", "x:y", "x\r\ny", ""])("refuses %j as a header to put a key in", (name) => {
    expect(headerNameProblem(name)).toBeTruthy();
  });
  it.each(["Authorization", "X-API-Key", "Ocp-Apim-Subscription-Key"])("accepts %s", (name) => expect(headerNameProblem(name)).toBeNull());
});

describe("reading a saved sign-in", () => {
  it("sends an access token as Bearer, and a key as it is in the header it was given", () => {
    expect(readSavedLogin(sealSecrets({ auth_type: "bearer", token_value: "tok" }, ["token_value"]))).toEqual({ type: "header", name: "Authorization", value: "Bearer tok" });
    expect(readSavedLogin(sealSecrets({ auth_type: "bearer", token_value: "k1", header_name: "X-API-Key" }, ["token_value"]))).toEqual({ type: "header", name: "X-API-Key", value: "k1" });
  });

  it("reads OAuth2 details", () => {
    const row = sealSecrets({ auth_type: "oauth2", oauth_token_url: client.tokenUrl, oauth_client_id: client.clientId, oauth_client_secret: client.clientSecret, oauth_scope: "read:all", oauth_audience: null, oauth_client_auth: "basic" }, ["oauth_client_secret"]);
    expect(readSavedLogin(row)).toEqual(client);
  });

  it("is nothing without a row, and unreadable when any secret can't be opened", () => {
    expect(readSavedLogin(null)).toBeNull();
    expect(readSavedLogin({ auth_type: "bearer", token_value: "enc:v1:bad" })).toEqual({ type: "unreadable" });
    expect(readSavedLogin({ auth_type: "cookie", cookie_value: "enc:v1:bad" })).toEqual({ type: "unreadable" });
    expect(readSavedLogin({ auth_type: "oauth2", oauth_client_secret: "enc:v1:bad" })).toEqual({ type: "unreadable" });
  });

  it("is unreadable when a row is there with half its details, never 'no sign-in'", () => {
    expect(readSavedLogin({ auth_type: "bearer", token_value: null })).toEqual({ type: "unreadable" });
    expect(readSavedLogin({ auth_type: "carrier-pigeon" })).toEqual({ type: "unreadable" });
  });
});

describe("asking for an OAuth2 token", () => {
  const sent = () => {
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit];
    return { url, init, headers: new Headers(init.headers), form: new URLSearchParams(String(init.body)) };
  };

  it("sends the client's details in the header, form-encoded first as the standard asks", async () => {
    fetchMock.mockResolvedValue(json({ access_token: "at", token_type: "Bearer", expires_in: 600 }));
    expect(await requestToken(client)).toEqual({ ok: true, token: "at" });
    const { url, init, headers, form } = sent();
    expect(url).toBe(client.tokenUrl);
    expect(init).toMatchObject({ method: "POST", redirect: "manual" });
    expect(headers.get("authorization")).toBe(`Basic ${Buffer.from("scan%3Aner:s3+cret").toString("base64")}`);
    expect(Object.fromEntries(form)).toEqual({ grant_type: "client_credentials", scope: "read:all" });
  });

  it("sends them in the body when the service wants that, with an audience", async () => {
    fetchMock.mockResolvedValue(json({ access_token: "at" }));
    await requestToken({ ...client, scope: null, audience: "https://api.example.com", clientAuth: "body" });
    const { headers, form } = sent();
    expect(headers.has("authorization")).toBe(false);
    expect(Object.fromEntries(form)).toEqual({ grant_type: "client_credentials", audience: "https://api.example.com", client_id: "scan:ner", client_secret: "s3 cret" });
  });

  it.each([
    ["wrong details", () => json({ error: "invalid_client", error_description: "secret s3 cret is wrong" }, 401), /client ID or secret/],
    ["a scope it doesn't know", () => json({ error: "invalid_scope" }, 400), /scope/],
    ["a grant it won't give", () => json({ error: "unauthorized_client" }, 400), /isn't allowed/],
    ["some other refusal", () => json({ error: "<script>" }, 400), /refused/],
    ["an outage", () => json({}, 503), /didn't answer/],
    ["a redirect", () => new Response(null, { status: 302, headers: { location: "https://elsewhere.example" } }), /another address/],
    ["a page instead of a token", () => new Response("<html>", { status: 200 }), /no token/],
    ["a token of another kind", () => json({ access_token: "at", token_type: "mac" }), /kind of token/],
    ["a token that isn't safe in a header", () => json({ access_token: "a\r\nb" }), /no token/],
  ])("explains %s without repeating what the service said", async (_what, reply, expected) => {
    fetchMock.mockResolvedValue(reply());
    const result = await requestToken(client);
    expect(result).toMatchObject({ ok: false, problem: expect.stringMatching(expected) });
    expect(JSON.stringify(result)).not.toMatch(/s3 cret|script/);
  });

  it("explains no answer at all, and never sends the secret unencrypted", async () => {
    fetchMock.mockRejectedValue(new Error("connect ECONNREFUSED s3 cret"));
    expect(await requestToken(client)).toMatchObject({ ok: false, problem: expect.stringMatching(/didn't answer/) });
    fetchMock.mockClear();
    expect(await requestToken({ ...client, tokenUrl: "http://login.example.com/token" })).toMatchObject({ ok: false });
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("signing in for a scan", () => {
  it("passes a saved cookie, password or key straight through", async () => {
    expect(await signInToSite(null)).toEqual({ state: "none" });
    expect(await signInToSite({ type: "header", name: "X-API-Key", value: "k" })).toEqual({ state: "ready", credential: { type: "header", name: "X-API-Key", value: "k" } });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("swaps OAuth2 details for a token", async () => {
    fetchMock.mockResolvedValue(json({ access_token: "at" }));
    expect(await signInToSite(client)).toEqual({ state: "ready", credential: { type: "header", name: "Authorization", value: "Bearer at" } });
  });

  it("says it couldn't sign in, rather than scan signed out", async () => {
    fetchMock.mockResolvedValue(json({ error: "invalid_client" }, 401));
    expect(await signInToSite(client)).toMatchObject({ state: "failed", note: expect.stringMatching(/couldn't sign in/) });
    expect(await signInToSite({ type: "unreadable" })).toMatchObject({ state: "failed" });
  });

  it("doesn't use a token that has run out", async () => {
    const ended = { type: "header" as const, name: "Authorization", value: `Bearer ${jwt({ exp: NOW.getTime() / 1000 - 60 })}` };
    expect(await signInToSite(ended, NOW)).toMatchObject({ state: "failed", note: expect.stringMatching(/ran out on 10 January 2027/) });
    const current = { ...ended, value: `Bearer ${jwt({ exp: NOW.getTime() / 1000 + 60 })}` };
    expect(await signInToSite(current, NOW)).toMatchObject({ state: "ready" });
  });

  it("reads an end date only from a token that has one", () => {
    expect(tokenExpiry(jwt({ exp: 1800000000 }))).toEqual(new Date(1800000000 * 1000));
    for (const t of ["opaque", jwt({}), jwt({ exp: "soon" }), jwt({ exp: 1e20 }), "a.b.c", ""]) expect(tokenExpiry(t)).toBeNull();
  });
});
