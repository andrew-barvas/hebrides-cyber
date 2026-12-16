import { describe, it, expect, vi, beforeEach } from "vitest";
import { createMocks, type RequestMethod } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";

const { authenticateApiRequestMock } = vi.hoisted(() => ({ authenticateApiRequestMock: vi.fn() }));

type Result = { data: unknown; error: { code?: string; message: string } | null };
let result: Result;
/** Answers for successive queries, before falling back to `result`. */
let queue: Result[];
let filters: unknown[][];

function builder() {
  const b: Record<string, unknown> = {};
  for (const m of ["select", "eq", "order", "limit"]) {
    b[m] = (...args: unknown[]) => {
      filters.push([m, ...args]);
      return b;
    };
  }
  b.then = (resolve: (v: unknown) => unknown) => Promise.resolve(queue.shift() ?? result).then(resolve);
  return b;
}

vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: authenticateApiRequestMock,
  supabaseAdmin: { from: (t: string) => (filters.push(["from", t]), builder()) },
}));

import handler from "@/pages/api/emerging-threats";

function call(method: RequestMethod = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method });
  return handler(req, res).then(() => res);
}

const row = {
  id: "a1", target_host: "shop.example", cve_id: "CVE-2021-41773", confidence: "affected", product: "Apache HTTP Server",
  detected_version: "2.4.49", kev_date_added: "2026-09-30", scan_id: "s1", matched_at: "2026-10-01T06:40:00Z", notified_at: "2026-10-01T06:41:00Z",
};

describe("/api/emerging-threats", () => {
  beforeEach(() => {
    authenticateApiRequestMock.mockReset().mockResolvedValue({ ownerId: "o1", via: "session" });
    result = { data: [row], error: null };
    queue = [];
    filters = [];
  });

  it("requires authentication", async () => {
    authenticateApiRequestMock.mockResolvedValue(null);
    expect((await call())._getStatusCode()).toBe(401);
  });

  it("only allows GET", async () => {
    expect((await call("POST"))._getStatusCode()).toBe(405);
  });

  it("returns the caller's own rows, newest first", async () => {
    const res = await call();
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toEqual({ available: true, alerts: [row] });
    expect(filters).toContainEqual(["from", "emerging_threat_alerts"]);
    expect(filters).toContainEqual(["eq", "owner", "o1"]);
    expect(filters).toContainEqual(["order", "matched_at", { ascending: false }]);
  });

  it("returns an empty list with a note before migration 045", async () => {
    result = { data: null, error: { code: "42P01", message: "relation does not exist" } };
    const res = await call();
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toMatchObject({ available: false, alerts: [], note: expect.stringContaining("045") });
  });

  it("500s on any other database error, without echoing it", async () => {
    result = { data: null, error: { code: "XX000", message: "boom in emerging_threat_alerts" } };
    const res = await call();
    expect(res._getStatusCode()).toBe(500);
    expect(JSON.stringify(res._getJSONData())).not.toContain("emerging_threat_alerts");
  });

  it("includes each alert's same-day recheck verdict (E-79, migration 098)", async () => {
    const rechecked = { ...row, recheck_status: "confirmed", rechecked_at: "2026-10-01T07:10:00Z" };
    result = { data: [rechecked], error: null };
    const res = await call();
    expect(res._getJSONData()).toEqual({ available: true, alerts: [rechecked] });
    expect(filters.find((f) => f[0] === "select")![1]).toContain("recheck_status, rechecked_at");
  });

  it("falls back to the pre-098 columns until that migration is applied", async () => {
    queue = [{ data: null, error: { code: "42703", message: "column recheck_status does not exist" } }];
    const res = await call();
    expect(res._getStatusCode()).toBe(200);
    expect(res._getJSONData()).toEqual({ available: true, alerts: [row] });
    const selects = filters.filter((f) => f[0] === "select").map((f) => f[1] as string);
    expect(selects).toHaveLength(2);
    expect(selects[1]).not.toContain("recheck_status");
  });
});
