import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { portalMock, getUserMock, subMock } = vi.hoisted(() => ({ portalMock: vi.fn(), getUserMock: vi.fn(), subMock: vi.fn() }));

vi.mock("@/lib/stripeClient", () => ({ getStripe: () => ({ billingPortal: { sessions: { create: portalMock } } }) }));
vi.mock("@/lib/supabaseAdmin", () => ({
  supabaseAdmin: {
    auth: { getUser: getUserMock },
    from: () => ({ select: () => ({ eq: () => ({ maybeSingle: subMock }) }) }),
  },
}));

import handler from "@/pages/api/stripe/customer-portal";

const token = (aal: string) => `h.${Buffer.from(JSON.stringify({ aal })).toString("base64url")}.s`;
async function open(aal: string) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "POST", headers: { authorization: `Bearer ${token(aal)}` } });
  await handler(req, res);
  return res._getStatusCode();
}

describe("POST /api/stripe/customer-portal", () => {
  beforeEach(() => {
    portalMock.mockReset().mockResolvedValue({ url: "https://billing.stripe.com/p" });
    subMock.mockReset().mockResolvedValue({ data: { stripe_customer_id: "cus_1" } });
    getUserMock.mockReset().mockResolvedValue({ data: { user: { id: "u1", factors: [{ status: "verified" }] } }, error: null });
  });

  it("opens billing only once two-step sign-in is complete", async () => {
    expect(await open("aal1")).toBe(401);
    expect(portalMock).not.toHaveBeenCalled();
    expect(await open("aal2")).toBe(200);
  });

  it("doesn't tell a customer they have no subscription when it couldn't be read", async () => {
    subMock.mockResolvedValue({ data: null, error: { message: "timeout" } });
    expect(await open("aal2")).toBe(500);
  });

  it("opens billing for someone without two-step sign-in", async () => {
    getUserMock.mockResolvedValue({ data: { user: { id: "u1" } }, error: null });
    expect(await open("aal1")).toBe(200);
  });
});
