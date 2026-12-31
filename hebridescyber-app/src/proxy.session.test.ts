// @vitest-environment node
// The page guard must pass on what Supabase did to the sign-in's cookie:
// cleared because the sign-in ended, or renewed because its token ran out.
import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { proxy } from "./proxy";

const COOKIE = "sb-placeholder-auth-token";
const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
const now = () => Math.floor(Date.now() / 1000);
const USER = { id: "u1", aud: "authenticated", email: "a@example.test", app_metadata: {}, user_metadata: {}, created_at: "2026-01-01T00:00:00Z" };

function session(name: string, exp: number) {
  const access_token = `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: "u1", exp, name })}.c2ln`;
  return { access_token, refresh_token: `refresh-${name}`, token_type: "bearer", expires_in: 3600, expires_at: exp, user: USER };
}

function request(path: string, held: object, browser?: string) {
  return new NextRequest(`https://www.hebridescyber.co.uk${path}`, { headers: { cookie: `${COOKIE}=base64-${b64(held)}`, ...(browser ? { "user-agent": browser } : {}) } });
}

function supabaseAnswers(answer: (url: string) => Response) {
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => answer(String(input instanceof Request ? input.url : input))));
}

afterEach(() => vi.unstubAllGlobals());

describe("the sign-in's cookie", () => {
  it("is cleared when the sign-in was ended, so the sign-in page doesn't think they're signed in", async () => {
    supabaseAnswers(() => Response.json({ code: 403, error_code: "session_not_found", msg: "gone" }, { status: 403 }));
    const res = await proxy(request("/dashboard/scans", session("old", now() + 3600)));
    expect(res.headers.get("location")).toContain("/login?redirect=%2Fdashboard%2Fscans");
    expect(res.cookies.get(COOKIE)).toMatchObject({ value: "", maxAge: 0 });
    expect(res.headers.get("cache-control")).toContain("no-store");
  });

  it("is replaced when the token was renewed, so the browser doesn't keep a used one", async () => {
    supabaseAnswers((url) => (url.includes("/token") ? Response.json(session("new", now() + 3600)) : Response.json(USER)));
    const res = await proxy(request("/dashboard", session("old", now() - 60)));
    expect(res.headers.get("location")).toBeNull();
    const held = res.cookies.get(COOKIE)?.value ?? "";
    expect(Buffer.from(held.replace("base64-", ""), "base64url").toString()).toContain("refresh-new");
    expect(res.headers.get("cache-control")).toContain("no-store");
    // The page being rendered reads the renewed sign-in too, not the one that ran out.
    expect(res.headers.get("x-middleware-request-cookie")).toBe(`${COOKIE}=${held}`);
  });

  it("is renewed in the browser's name, so the list of signed-in devices doesn't show our server", async () => {
    const renewedBy: Array<string | null> = [];
    vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      if (!String(input).includes("/token")) return Response.json(USER);
      renewedBy.push(new Headers(init?.headers).get("user-agent"));
      return Response.json(session("new", now() + 3600));
    }));
    await proxy(request("/dashboard", session("old", now() - 60), "Mozilla/5.0 (iPhone)"));
    await proxy(request("/dashboard", session("old", now() - 60)));
    expect(renewedBy).toEqual(["Mozilla/5.0 (iPhone)", null]);
  });

  it("is left alone when Supabase can't be reached", async () => {
    supabaseAnswers(() => Response.json({ msg: "down" }, { status: 500 }));
    const res = await proxy(request("/dashboard", session("old", now() + 3600)));
    expect(res.cookies.getAll()).toEqual([]);
  });
});
