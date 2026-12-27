import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const m = vi.hoisted(() => ({ auth: vi.fn(), gate: vi.fn(), load: vi.fn(), create: vi.fn(), update: vi.fn(), remove: vi.fn(), assign: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ authenticateApiRequest: m.auth, supabaseAdmin: {} }));
vi.mock("@/lib/planAccess", () => ({ planGate: m.gate }));
vi.mock("@/lib/clients", () => ({ MAX_CLIENTS: 200, loadClients: m.load, createClient: m.create, updateClient: m.update, deleteClient: m.remove, setSiteClient: m.assign }));

import handler from "@/pages/api/account/clients";

const CLIENT = "11111111-1111-4111-8111-111111111111";
const SITE = "22222222-2222-4222-8222-222222222222";
async function call(method: string, body = {}) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: method as RequestMethod, body });
  await handler(req, res);
  return res;
}
const status = async (method: string, body = {}) => (await call(method, body))._getStatusCode();

describe("/api/account/clients", () => {
  beforeEach(() => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    m.auth.mockReset().mockResolvedValue({ ownerId: "u1", via: "session" });
    m.gate.mockReset().mockResolvedValue("ok");
    m.load.mockReset().mockResolvedValue({ clients: [], sites: {} });
    m.create.mockReset().mockResolvedValue({ status: "ok", client: { id: CLIENT } });
    m.update.mockReset().mockResolvedValue({ status: "ok", client: { id: CLIENT } });
    m.remove.mockReset().mockResolvedValue(true);
    m.assign.mockReset().mockResolvedValue(true);
  });

  it("works on the caller's own account, whatever owner is sent", async () => {
    expect((await call("GET"))._getJSONData()).toEqual({ canEdit: true, clients: [], sites: {} });
    expect(await status("POST", { name: " Acme ", owner: "someone-else" })).toBe(200);
    expect(m.create).toHaveBeenCalledWith(expect.anything(), "u1", { name: "Acme" });
    expect(await status("PATCH", { clientId: CLIENT, archived: true })).toBe(200);
    expect(m.update).toHaveBeenCalledWith(expect.anything(), "u1", CLIENT, { archived: true });
    expect(await status("PUT", { siteId: SITE, clientId: CLIENT })).toBe(200);
    expect(m.assign).toHaveBeenCalledWith(expect.anything(), "u1", SITE, CLIENT);
  });

  it("below Agency, lets an account look, delete and clear, but not add, change or assign", async () => {
    m.gate.mockResolvedValue("denied");
    expect((await call("GET"))._getJSONData().canEdit).toBe(false);
    expect(await status("DELETE", { clientId: CLIENT })).toBe(200);
    expect(await status("PUT", { siteId: SITE, clientId: null })).toBe(200);
    m.assign.mockClear();
    expect(await status("POST", { name: "Acme" })).toBe(403);
    expect(await status("PATCH", { clientId: CLIENT, name: "Acme" })).toBe(403);
    expect(await status("PUT", { siteId: SITE, clientId: CLIENT })).toBe(403);
    for (const fn of [m.create, m.update, m.assign]) expect(fn).not.toHaveBeenCalled();
  });

  it("doesn't tell a paying customer to upgrade when the plan can't be read", async () => {
    m.gate.mockResolvedValue("error");
    expect(await status("GET")).toBe(500);
    expect(await status("POST", { name: "Acme" })).toBe(500);
    expect(m.create).not.toHaveBeenCalled();
  });

  it("refuses bad details", async () => {
    for (const body of [{}, { name: "  " }, { name: "x".repeat(101) }, { name: "Acme", contactEmail: "not-an-email" }]) expect(await status("POST", body)).toBe(400);
    expect(await status("PATCH", { clientId: CLIENT })).toBe(400);
    expect(await status("DELETE", { clientId: "nope" })).toBe(400);
    expect(await status("PUT", { siteId: SITE })).toBe(400);
    expect(await status("POST", { name: "Acme", contactEmail: "" })).toBe(200);
  });

  it("says what was wrong, without the details of a failure", async () => {
    m.create.mockResolvedValue({ status: "name_taken" });
    expect(await status("POST", { name: "Acme" })).toBe(409);
    m.create.mockResolvedValue({ status: "too_many" });
    expect(await status("POST", { name: "Acme" })).toBe(409);
    m.update.mockResolvedValue({ status: "not_found" });
    expect(await status("PATCH", { clientId: CLIENT, name: "x" })).toBe(404);
    m.remove.mockResolvedValue(false);
    expect(await status("DELETE", { clientId: CLIENT })).toBe(404);
    m.assign.mockResolvedValue(false);
    expect(await status("PUT", { siteId: SITE, clientId: CLIENT })).toBe(404);
    m.load.mockRejectedValue(new Error("secret table"));
    const res = await call("GET");
    expect(res._getStatusCode()).toBe(500);
    expect(res._getData()).not.toContain("secret table");
  });

  it("refuses other methods, signed-out callers and API keys", async () => {
    expect(await status("HEAD")).toBe(405);
    m.auth.mockResolvedValue({ ownerId: "u1", via: "key" });
    expect(await status("GET")).toBe(403);
    m.auth.mockResolvedValue(null);
    expect(await status("GET")).toBe(401);
    expect(m.load).not.toHaveBeenCalled();
  });
});
