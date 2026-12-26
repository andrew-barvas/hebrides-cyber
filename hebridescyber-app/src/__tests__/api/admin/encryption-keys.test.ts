import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { requireAdminMock } = vi.hoisted(() => ({ requireAdminMock: vi.fn() }));
vi.mock("@/lib/adminAuth", () => ({ requireAdmin: requireAdminMock }));

import handler from "@/pages/api/admin/encryption-keys";

const A = Buffer.alloc(32, 7).toString("base64");
const B = Buffer.alloc(32, 9).toString("base64");

async function call(method: "GET" | "POST" = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method });
  await handler(req, res);
  return { status: res._getStatusCode(), json: JSON.parse(res._getData()) };
}

describe("GET /api/admin/encryption-keys", () => {
  beforeEach(() => {
    requireAdminMock.mockReset();
    requireAdminMock.mockResolvedValue("admin-1");
    vi.stubEnv("CREDENTIALS_ENC_KEY", A);
    vi.stubEnv("CREDENTIALS_ENC_KEY_SECOND", "");
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("is for admins, and only reads", async () => {
    requireAdminMock.mockResolvedValue(null);
    expect((await call()).status).toBe(403);
    expect((await call("POST")).status).toBe(405);
  });

  it("gives a short code for each key, the same wherever the key is the same, and never the key", async () => {
    const one = (await call()).json;
    expect(one).toEqual({ current: expect.stringMatching(/^[0-9a-f]{8}$/), second: null, secondState: "none" });

    vi.stubEnv("CREDENTIALS_ENC_KEY", B);
    vi.stubEnv("CREDENTIALS_ENC_KEY_SECOND", A);
    const two = (await call()).json;
    expect(two.second).toBe(one.current);
    expect(two.current).not.toBe(one.current);
    expect(two.secondState).toBe("ready");
    expect(JSON.stringify(two)).not.toContain(A.slice(0, 8));
  });

  it("says when a key is missing or mistyped", async () => {
    vi.stubEnv("CREDENTIALS_ENC_KEY", "short");
    vi.stubEnv("CREDENTIALS_ENC_KEY_SECOND", "alsoshort");
    expect((await call()).json).toEqual({ current: null, second: null, secondState: "invalid" });
  });
});
