import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import type { FakeCall, FakeResult } from "@/lib/kitWatch/testFixtures";

const { adminMock, auditMock, state } = vi.hoisted(() => ({
  adminMock: vi.fn(),
  auditMock: vi.fn(),
  state: { respond: (() => ({})) as (c: FakeCall) => FakeResult, calls: [] as FakeCall[] },
}));

vi.mock("@/lib/adminAuth", async () => {
  const { fakeSupabase } = await import("@/lib/kitWatch/testFixtures");
  return {
    requireAdmin: adminMock,
    supabaseAdmin: {
      from: (t: string) =>
        fakeSupabase((c) => {
          state.calls.push(c);
          return state.respond(c);
        }).client.from(t),
    },
  };
});
vi.mock("@/lib/audit", () => ({ logAuditEvent: auditMock }));

import handler from "@/pages/api/admin/kit-watch";

// node-mocks-http types the body as unknown here; the tests read fields off it.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const json = (r: { _getJSONData: () => unknown }) => r._getJSONData() as any;


const ID = "11111111-1111-4111-8111-111111111111";
const call = (method: RequestMethod, body?: Record<string, unknown>) => {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, body });
  return handler(req, res).then(() => res);
};

beforeEach(() => {
  adminMock.mockReset().mockResolvedValue("admin-1");
  auditMock.mockReset();
  state.calls = [];
  state.respond = () => ({ data: [{ id: ID, owner: "o", other_name: "Buffalo NAS", model: null, version: null, created_at: "2026-12-01" }] });
});

describe("/api/admin/kit-watch", () => {
  it("is admin-only", async () => {
    adminMock.mockResolvedValueOnce(null);
    expect((await call("GET"))._getStatusCode()).toBe(403);
  });

  it("lists unmapped free-text items with the catalogue to map them to", async () => {
    const res = await call("GET");
    expect(res._getStatusCode()).toBe(200);
    expect(json(res).unmapped).toHaveLength(1);
    expect(json(res).catalogue[0]).toEqual({ id: "fortinet-fortigate", name: "Fortinet FortiGate firewall (FortiOS)" });
    expect(state.calls[0].filters).toContainEqual(["is", "catalogue_id", null]);
  });

  it("maps an item, queues its check, and audits", async () => {
    state.respond = () => ({ data: { id: ID, owner: "o", other_name: "Buffalo NAS" } });
    const res = await call("PATCH", { id: ID, catalogueId: "synology-dsm" });
    expect(res._getStatusCode()).toBe(200);
    expect(state.calls[0].values).toMatchObject({ catalogue_id: "synology-dsm", check_status: "pending", check_note: null });
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ actorId: "admin-1", action: "kit_item.mapped", metadata: { catalogue_id: "synology-dsm", other_name: "Buffalo NAS", owner: "o" } }));
  });

  it("validates, and reports missing items and errors", async () => {
    expect((await call("PATCH", { id: "x", catalogueId: "synology-dsm" }))._getStatusCode()).toBe(400);
    expect((await call("PATCH", { id: ID, catalogueId: "nope" }))._getStatusCode()).toBe(400);
    state.respond = () => ({ data: null });
    expect((await call("PATCH", { id: ID, catalogueId: "synology-dsm" }))._getStatusCode()).toBe(404);
    state.respond = () => ({ error: { message: "boom" } });
    expect((await call("PATCH", { id: ID, catalogueId: "synology-dsm" }))._getStatusCode()).toBe(500);
    expect((await call("GET"))._getStatusCode()).toBe(500);
    expect((await call("DELETE"))._getStatusCode()).toBe(405);
  });
});
