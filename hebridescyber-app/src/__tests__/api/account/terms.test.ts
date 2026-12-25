import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { auth, record, read } = vi.hoisted(() => ({ auth: vi.fn(), record: vi.fn(), read: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: auth,
  supabaseAdmin: { from: () => ({ select: () => ({ eq: (_c: string, id: string) => ({ maybeSingle: () => read(id) }) }) }) },
}));
vi.mock("@/lib/terms", async (original) => ({ ...(await original<typeof import("@/lib/terms")>()), recordTermsAcceptance: record }));

import handler from "@/pages/api/account/terms";
import { TERMS_UPDATED, TERMS_VERSION } from "@/lib/terms";

async function call(method: RequestMethod, body: Record<string, unknown> = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body });
  await handler(req, res);
  return { status: res._getStatusCode(), body: res._getJSONData() };
}

beforeEach(() => {
  auth.mockReset().mockResolvedValue({ ownerId: "u1", via: "session" });
  record.mockReset().mockResolvedValue({ ok: true, recorded: true });
  read.mockReset().mockResolvedValue({ data: { email: "a@example.test", terms_version: null }, error: null });
});

describe("/api/account/terms", () => {
  it("needs a signed-in person, not an API key", async () => {
    auth.mockResolvedValueOnce(null);
    expect((await call("GET")).status).toBe(401);
    auth.mockResolvedValueOnce({ ownerId: "u1", via: "key" });
    expect((await call("POST", { version: TERMS_VERSION })).status).toBe(403);
    expect(record).not.toHaveBeenCalled();
    expect((await call("PUT")).status).toBe(405);
  });

  it("asks when the current version hasn't been accepted", async () => {
    expect((await call("GET")).body).toEqual({ version: TERMS_VERSION, updated: TERMS_UPDATED, accepted: false, before: false });
    read.mockResolvedValueOnce({ data: { terms_version: "2020-01-01" }, error: null });
    expect((await call("GET")).body).toMatchObject({ accepted: false, before: true });
    read.mockResolvedValueOnce({ data: { terms_version: TERMS_VERSION }, error: null });
    expect((await call("GET")).body).toMatchObject({ accepted: true });
    expect(read).toHaveBeenCalledWith("u1");
  });

  it("asks nobody before the migration is applied, and hides other database errors", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    read.mockResolvedValueOnce({ data: null, error: { code: "42703", message: "column users.terms_version does not exist" } });
    expect(await call("GET")).toMatchObject({ status: 200, body: { accepted: true } });
    read.mockResolvedValueOnce({ data: null, error: { code: "XX000", message: "secret detail" } });
    const failed = await call("GET");
    expect(failed.status).toBe(500);
    expect(JSON.stringify(failed.body)).not.toContain("secret detail");
    vi.restoreAllMocks();
  });

  it("records the version the person was shown, and only the current one", async () => {
    expect(await call("POST", { version: TERMS_VERSION })).toMatchObject({ status: 200, body: { accepted: true } });
    expect(record).toHaveBeenCalledWith(expect.anything(), { id: "u1", email: "a@example.test" }, "prompt");
    record.mockClear();
    expect((await call("POST", { version: "2020-01-01" })).status).toBe(409);
    expect((await call("POST", {})).status).toBe(400);
    expect(record).not.toHaveBeenCalled();
  });

  it("says so when it couldn't be recorded", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    record.mockResolvedValueOnce({ ok: false, error: { message: "down" } });
    expect((await call("POST", { version: TERMS_VERSION })).status).toBe(500);
    vi.restoreAllMocks();
  });
});
