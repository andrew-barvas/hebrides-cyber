import { expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { requireAdmin, siteSetup } = vi.hoisted(() => ({ requireAdmin: vi.fn(), siteSetup: vi.fn() }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin, supabaseAdmin: {} }));
vi.mock("@/lib/siteSetup", () => ({ siteSetup }));
import handler from "@/pages/api/admin/site-setup";

async function call(method: "GET" | "POST" = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method });
  await handler(req, res);
  return res;
}

it("answers admins only, and only to GET", async () => {
  requireAdmin.mockResolvedValue(null);
  expect((await call())._getStatusCode()).toBe(403);
  expect(siteSetup).not.toHaveBeenCalled();
  requireAdmin.mockResolvedValue("admin");
  siteSetup.mockResolvedValue([{ id: "email" }]);
  expect((await call("POST"))._getStatusCode()).toBe(405);
  const res = await call();
  expect(res._getJSONData()).toEqual({ checks: [{ id: "email" }] });
  expect(res.getHeader("Cache-Control")).toContain("no-store");
});
