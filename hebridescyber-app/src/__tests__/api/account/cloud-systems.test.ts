import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { auth, gate, look } = vi.hoisted(() => ({ auth: vi.fn(), gate: vi.fn(), look: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: auth, supabaseAdmin: {} }));
vi.mock("@/lib/planAccess", () => ({ planGate: gate }));
vi.mock("@/lib/cloudSystems/store", () => ({ lookAtCloudAccount: look }));

import handler from "@/pages/api/account/cloud-systems";

const ID = "aaaaaaaa-0000-4000-8000-000000000001";
let n = 0;
async function call(body: unknown, method: "GET" | "POST" = "POST") {
  const { req, res } = createMocks({ method, body: body as never });
  await handler(req as unknown as NextApiRequest, res as unknown as NextApiResponse);
  return { status: res._getStatusCode(), json: JSON.parse(res._getData()) };
}

beforeEach(() => {
  auth.mockReset().mockResolvedValue({ ownerId: `owner-${n++}`, via: "session" });
  gate.mockReset().mockResolvedValue("ok");
  look.mockReset().mockResolvedValue({ status: "read", found: 3, unread: [] });
});

describe("POST /api/account/cloud-systems", () => {
  it("looks at the caller's own connection, with a time limit", async () => {
    expect(await call({ id: ID })).toEqual({ status: 200, json: { status: "read", found: 3, unread: [] } });
    expect(look).toHaveBeenCalledWith({}, { ownerId: expect.stringMatching(/^owner-/), id: ID }, { signal: expect.any(AbortSignal) });
  });

  it("answers what happened", async () => {
    look.mockResolvedValue({ status: "not_found" });
    expect((await call({ id: ID })).status).toBe(404);
    look.mockResolvedValue({ status: "failed" });
    expect((await call({ id: ID })).status).toBe(502);
    look.mockResolvedValue({ status: "refused" });
    expect(await call({ id: ID })).toEqual({ status: 200, json: { status: "refused" } });
  });

  it("needs a signed-in session, the Agency plan and an id", async () => {
    expect((await call({}, "GET")).status).toBe(405);
    expect((await call({ id: "x" })).status).toBe(400);
    gate.mockResolvedValue("denied");
    expect((await call({ id: ID })).status).toBe(403);
    gate.mockResolvedValue("error");
    expect((await call({ id: ID })).status).toBe(500);
    auth.mockResolvedValue({ ownerId: "o", via: "key" });
    expect((await call({ id: ID })).status).toBe(403);
    auth.mockResolvedValue(null);
    expect((await call({ id: ID })).status).toBe(401);
    expect(look).not.toHaveBeenCalled();
  });

  it("is limited", async () => {
    auth.mockResolvedValue({ ownerId: "busy", via: "session" });
    const answers = [];
    for (let i = 0; i < 13; i++) answers.push((await call({ id: ID })).status);
    expect(answers.at(-1)).toBe(429);
  });
});
