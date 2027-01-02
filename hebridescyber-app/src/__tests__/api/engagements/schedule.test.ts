// @vitest-environment node
import { beforeEach, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const h = vi.hoisted(() => ({ requireAdmin: vi.fn(), load: vi.fn() }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: h.requireAdmin, supabaseAdmin: {} }));
vi.mock("@/lib/engagementSchedule", () => ({ loadSchedule: h.load }));
import handler from "@/pages/api/admin/engagement-schedule";

beforeEach(() => {
  h.requireAdmin.mockReset().mockResolvedValue("admin");
  h.load.mockReset().mockResolvedValue({ ok: true, data: [] });
});
async function call(method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method });
  await handler(req, res);
  return { status: res._getStatusCode(), json: res._getJSONData() };
}

it("is for admins only, and only reads", async () => {
  expect(await call()).toEqual({ status: 200, json: { entries: [] } });
  expect((await call("POST")).status).toBe(405);
  h.load.mockClear();
  h.requireAdmin.mockResolvedValue(null);
  expect((await call()).status).toBe(403);
  expect(h.load).not.toHaveBeenCalled();
});

it("says when it couldn't be read", async () => {
  h.load.mockResolvedValue({ ok: false, error: { message: "down" } });
  expect((await call()).status).toBe(500);
  h.load.mockResolvedValue({ ok: false, error: { message: "missing", code: "42P01" } });
  expect((await call()).status).toBe(503);
});
