import { beforeEach, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ auth: vi.fn(), check: vi.fn(), limit: vi.fn(), db: null as unknown }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.auth, supabaseAdmin: { from: (t: string) => (m.db as MemoryDb).client.from(t) } }));
vi.mock("@/lib/signInChecks", () => ({ checkSignIn: m.check }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.limit }));
vi.mock("@sentry/nextjs", () => ({ captureException: vi.fn(), captureMessage: vi.fn() }));
import handler from "@/pages/api/account/sign-in-check";

const BROWSER = "b".repeat(43);
const jwt = (claims: object) => `x.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.y`;
async function call(body: object = { browser: BROWSER }, claims: object = { session_id: "s1", amr: [{ timestamp: 1_798_700_000 }] }, method: RequestMethod = "POST") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body, headers: { authorization: `Bearer ${jwt(claims)}`, "user-agent": "UA" } });
  await handler(req, res);
  return res;
}
beforeEach(() => {
  m.auth.mockReset().mockResolvedValue({ ownerId: "u1", via: "session" });
  m.check.mockReset().mockResolvedValue("told");
  m.limit.mockReset().mockResolvedValue({ allowed: true });
  m.db = memoryDb({ sign_in_checks: [] });
});

it("checks the caller's own sign-in, and never says what it found", async () => {
  const res = await call();
  expect([res._getStatusCode(), res._getJSONData()]).toEqual([200, { ok: true }]);
  expect(m.check).toHaveBeenCalledWith(expect.anything(), { session: "s1", userId: "u1", signedIn: new Date(1_798_700_000_000), userAgent: "UA" }, BROWSER, process.env.NEXT_PUBLIC_SITE_URL || undefined);
});

it("refuses anything but a signed-in browser", async () => {
  expect((await call({}, {}, "GET"))._getStatusCode()).toBe(405);
  expect((await call({ browser: "short" }))._getStatusCode()).toBe(400);
  expect((await call(undefined, {}))._getStatusCode()).toBe(400);
  m.limit.mockResolvedValueOnce({ allowed: false, retryAfterSeconds: 9 });
  expect((await call())._getStatusCode()).toBe(429);
  m.auth.mockResolvedValueOnce({ ownerId: "u1", via: "key" });
  expect((await call())._getStatusCode()).toBe(403);
  m.auth.mockResolvedValueOnce(null);
  expect((await call())._getStatusCode()).toBe(401);
  expect(m.check).not.toHaveBeenCalled();
});

it("has the browser ask again before the migration, and when it couldn't check", async () => {
  (m.db as MemoryDb).fail({ table: "sign_in_checks", op: "select", code: "42P01", message: "no table", once: true });
  expect((await call())._getStatusCode()).toBe(503);
  m.check.mockRejectedValue(new Error("down"));
  expect((await call())._getStatusCode()).toBe(500);
});
