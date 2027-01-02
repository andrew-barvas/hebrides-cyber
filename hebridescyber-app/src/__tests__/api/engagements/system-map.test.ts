// @vitest-environment node
import { beforeEach, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const h = vi.hoisted(() => ({ access: vi.fn(), load: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: vi.fn(), supabaseAdmin: {} }));
vi.mock("@/lib/engagementAccess", () => ({ resolveEngagementAccess: h.access }));
vi.mock("@/lib/engagementSystemMap", () => ({ loadSystemMap: h.load }));
import handler from "@/pages/api/engagements/[id]/system-map";

const MAP = { groups: [], alone: [], behind: [], unknown: [], truncated: false };
beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
  h.access.mockReset().mockResolvedValue({ engagement: { id: "e1", owner: "o1" }, callerId: "o1", isOwner: true });
  h.load.mockReset().mockResolvedValue({ ok: true, data: MAP });
});
async function call(method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { id: "e1" } });
  await handler(req, res);
  return { status: res._getStatusCode(), body: String(res._getData()), cache: res.getHeader("Cache-Control") };
}

it("gives the map, uncached, and only reads", async () => {
  expect(await call()).toEqual({ status: 200, body: JSON.stringify({ map: MAP }), cache: "private, no-store" });
  expect((await call("POST")).status).toBe(405);
});

it("reads nothing for somebody who may not open the engagement", async () => {
  h.access.mockImplementation(async (_req: unknown, res: NextApiResponse) => {
    res.status(404).json({ error: "Engagement not found." });
    return null;
  });
  expect((await call()).status).toBe(404);
  expect(h.load).not.toHaveBeenCalled();
});

it("says when it couldn't be worked out, without the reason", async () => {
  h.load.mockResolvedValue({ ok: false, error: { message: "secret table" } });
  const r = await call();
  expect(r.status).toBe(500);
  expect(r.body).not.toContain("secret table");
});
