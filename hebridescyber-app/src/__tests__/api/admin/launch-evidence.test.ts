import { beforeEach, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { requireAdmin, launchEvidence } = vi.hoisted(() => ({ requireAdmin: vi.fn(), launchEvidence: vi.fn() }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin, supabaseAdmin: {} }));
vi.mock("@/lib/launchEvidence", () => ({ launchEvidence }));

import handler from "@/pages/api/admin/launch-evidence";

async function call(method: "GET" | "POST" = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method });
  await handler(req, res);
  return res;
}

beforeEach(() => {
  requireAdmin.mockReset().mockResolvedValue("admin");
  launchEvidence.mockReset().mockResolvedValue([{ id: "mode" }]);
});

it("is for admins only, and reads nothing for anyone else", async () => {
  requireAdmin.mockResolvedValue(null);
  expect((await call())._getStatusCode()).toBe(403);
  expect(launchEvidence).not.toHaveBeenCalled();
});

it("answers the checks, and only to GET", async () => {
  expect((await call("POST"))._getStatusCode()).toBe(405);
  const res = await call();
  expect(res._getJSONData()).toEqual({ checks: [{ id: "mode" }] });
  expect(res.getHeader("Cache-Control")).toContain("no-store");
});
