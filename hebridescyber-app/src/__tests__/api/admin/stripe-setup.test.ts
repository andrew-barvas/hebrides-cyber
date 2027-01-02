import { beforeEach, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { requireAdmin, stripeSetup, applyStripeSetup, audit } = vi.hoisted(() => ({ requireAdmin: vi.fn(), stripeSetup: vi.fn(), applyStripeSetup: vi.fn(), audit: vi.fn() }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin, supabaseAdmin: {} }));
vi.mock("@/lib/audit", () => ({ logAuditEvent: audit }));
vi.mock("@/lib/stripeClient", () => ({ getStripe: () => ({}) }));
vi.mock("@/lib/stripeSetup", () => ({ stripeSetup }));
vi.mock("@/lib/stripeApply", () => ({ applyStripeSetup }));

import handler from "@/pages/api/admin/stripe-setup";

async function call(method: "GET" | "POST" | "PUT" = "GET", body?: object) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body: body as never });
  await handler(req, res);
  return res;
}

beforeEach(() => {
  vi.stubEnv("STRIPE_SECRET_KEY", "sk_test_x");
  audit.mockReset();
  requireAdmin.mockReset().mockResolvedValue("admin");
  stripeSetup.mockReset().mockResolvedValue([{ id: "mode" }]);
  applyStripeSetup.mockReset().mockResolvedValue({ made: ["a price"], settings: { STRIPE_PRICE_X: "price_1" }, problems: [] });
});

it("is for admins only, and asks Stripe nothing for anyone else", async () => {
  requireAdmin.mockResolvedValue(null);
  expect((await call())._getStatusCode()).toBe(403);
  expect((await call("POST", { confirm: true }))._getStatusCode()).toBe(403);
  expect(stripeSetup).not.toHaveBeenCalled();
  expect(applyStripeSetup).not.toHaveBeenCalled();
});

it("answers the checks to GET and changes nothing", async () => {
  expect((await call("PUT"))._getStatusCode()).toBe(405);
  const res = await call();
  expect(res._getJSONData()).toEqual({ checks: [{ id: "mode" }] });
  expect(res.getHeader("Cache-Control")).toContain("no-store");
  expect(applyStripeSetup).not.toHaveBeenCalled();
});

it("sets Stripe up only when asked to plainly, records it, and answers with fresh checks", async () => {
  expect((await call("POST", {}))._getStatusCode()).toBe(400);
  expect(applyStripeSetup).not.toHaveBeenCalled();
  const res = await call("POST", { confirm: true });
  expect(res._getJSONData()).toMatchObject({ made: ["a price"], settings: { STRIPE_PRICE_X: "price_1" }, checks: [{ id: "mode" }] });
  expect(audit).toHaveBeenCalledWith({}, expect.objectContaining({ action: "admin.stripe_set_up", actorId: "admin" }));
});

it("needs Stripe's key first", async () => {
  vi.stubEnv("STRIPE_SECRET_KEY", "");
  expect((await call("POST", { confirm: true }))._getStatusCode()).toBe(409);
});
