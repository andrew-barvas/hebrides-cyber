import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { auth, audit } = vi.hoisted(() => ({ auth: vi.fn(), audit: vi.fn() }));
type Result = { data: unknown; error: { code?: string; message: string } | null };
let read: Result;
let write: Result;
const upserts: Array<{ row: Record<string, unknown>; options: unknown }> = [];

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: auth,
  supabaseAdmin: {
    from: (table: string) => {
      expect(table).toBe("ce_profiles");
      const b = {
        select: () => b,
        eq: (column: string, value: unknown) => (expect([column, value]).toEqual(["owner", "o1"]), b),
        maybeSingle: async () => read,
        upsert: async (row: Record<string, unknown>, options: unknown) => (upserts.push({ row, options }), write),
      };
      return b;
    },
  },
}));
vi.mock("@/lib/audit", () => ({ logAuditEvent: audit }));

import handler from "@/pages/api/account/ce-profile";

async function call(method: RequestMethod, body?: Record<string, unknown>) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body });
  await handler(req, res);
  return res;
}
const MISSING = { code: "42P01", message: 'relation "ce_profiles" does not exist' };

beforeEach(() => {
  auth.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
  audit.mockReset();
  upserts.length = 0;
  read = { data: null, error: null };
  write = { data: null, error: null };
});

describe("/api/account/ce-profile", () => {
  it("needs a sign-in, and only reads and saves", async () => {
    expect((await call("DELETE"))._getStatusCode()).toBe(405);
    auth.mockResolvedValue(null);
    expect((await call("GET"))._getStatusCode()).toBe(401);
  });

  it("gives back what was saved, and an empty list before anything is", async () => {
    expect((await call("GET"))._getJSONData()).toEqual({ available: true, cloudServices: [], certificateExpiresOn: null });
    read = { data: { cloud_services: [{ name: "Xero", mfa: "off" }], certificate_expires_on: "2027-09-01" }, error: null };
    expect((await call("GET"))._getJSONData()).toEqual({ available: true, cloudServices: [{ name: "Xero", mfa: "off" }], certificateExpiresOn: "2027-09-01" });
  });

  it("says a failed read failed, and that the migration is missing when it is", async () => {
    read = { data: null, error: { message: "timeout" } };
    expect((await call("GET"))._getStatusCode()).toBe(500);
    read = { data: null, error: MISSING };
    expect((await call("GET"))._getJSONData()).toMatchObject({ available: false });
    write = { data: null, error: MISSING };
    expect((await call("PUT", { cloudServices: [] }))._getStatusCode()).toBe(503);
    write = { data: null, error: { message: "timeout" } };
    expect((await call("PUT", { cloudServices: [] }))._getStatusCode()).toBe(500);
    expect(audit).not.toHaveBeenCalled();
  });

  it("saves the services without touching the date, and records how many", async () => {
    expect((await call("PUT", { cloudServices: [{ name: " Xero ", mfa: "admins" }] }))._getStatusCode()).toBe(200);
    expect(upserts).toEqual([{ row: { owner: "o1", cloud_services: [{ name: "Xero", mfa: "admins" }], updated_at: expect.any(String) }, options: { onConflict: "owner" } }]);
    expect(audit).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ ownerId: "o1", action: "ce_profile.saved", metadata: { services: 1 } }));
  });

  it("lets a new date be written about again, and a date be cleared", async () => {
    await call("PUT", { certificateExpiresOn: "2027-09-01" });
    await call("PUT", { certificateExpiresOn: null });
    expect(upserts.map((u) => u.row)).toEqual([
      { owner: "o1", certificate_expires_on: "2027-09-01", renewal_notice: null, updated_at: expect.any(String) },
      { owner: "o1", certificate_expires_on: null, renewal_notice: null, updated_at: expect.any(String) },
    ]);
  });

  it.each([{}, { cloudServices: [{ name: "", mfa: "off" }] }, { cloudServices: [{ name: "a", mfa: "off" }, { name: "A", mfa: "off" }] }, { certificateExpiresOn: "2027-02-30" }, { certificateExpiresOn: "soon" }])("refuses %j", async (body) => {
    expect((await call("PUT", body))._getStatusCode()).toBe(400);
    expect(upserts).toEqual([]);
  });
});
