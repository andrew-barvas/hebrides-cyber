// @vitest-environment node
import { beforeEach, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { fakeDb, type FakeDb } from "@/__tests__/helpers/fakeDb";

const { holder, authMock } = vi.hoisted(() => ({ holder: { db: null as FakeDb | null }, authMock: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: authMock, supabaseAdmin: { from: (t: string) => holder.db!.from(t) } }));
vi.mock("@sentry/nextjs", () => ({ captureMessage: vi.fn(), captureException: vi.fn() }));
import handler from "@/pages/api/account/site-alert-history";

const sent = (owner: string, title: string) => ({ owner, action: "site_alert.sent", created_at: new Date().toISOString(), metadata: { kind: "dns_changes", title, channels: ["email"], failed: [] } });
async function call(method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { owner: "them" } });
  await handler(req, res);
  return res;
}
beforeEach(() => {
  holder.db = fakeDb({ audit_logs: [sent("me", "Mine"), sent("them", "Theirs")] });
  authMock.mockResolvedValue({ ownerId: "me", via: "session" });
});

it("gives the caller's own history, whatever account they ask for", async () => {
  const res = await call();
  expect(res._getStatusCode()).toBe(200);
  expect(res._getJSONData()).toMatchObject({ days: 90, entries: [{ title: "Mine", sent: true }] });
  expect(res._getData()).not.toContain("Theirs");
});

it("is read-only and for a signed-in person", async () => {
  expect((await call("POST"))._getStatusCode()).toBe(405);
  authMock.mockResolvedValue({ ownerId: "me", via: "api_key" });
  expect((await call())._getStatusCode()).toBe(403);
  authMock.mockResolvedValue(null);
  expect((await call())._getStatusCode()).toBe(401);
});

it("answers 500 without the database's words when the log can't be read", async () => {
  holder.db!.failing.audit_logs = { message: "secret detail" };
  const res = await call();
  expect(res._getStatusCode()).toBe(500);
  expect(res._getData()).not.toContain("secret detail");
});
