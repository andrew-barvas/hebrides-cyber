import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

// The name looks public when it is checked, and is this computer when it is used.
vi.mock("node:dns/promises", async (original) => {
  const real = await original<typeof import("node:dns/promises")>();
  const over = { resolve4: async () => ["93.184.216.34"], resolve6: async () => [] };
  return { ...real, ...over, default: { ...real, ...over } };
});
const saved: unknown[] = [];
vi.mock("@/lib/apiAuth", () => {
  const b: Record<string, unknown> = {
    select: () => b,
    eq: () => b,
    maybeSingle: async () => ({ data: null, error: null }),
    insert: async (row: unknown) => (saved.push(row), { error: null }),
  };
  return { authenticateApiRequest: async () => ({ ownerId: "o1", via: "session" }), supabaseAdmin: { from: () => b } };
});

import handler from "@/pages/api/account/api-spec";

let server: Server;
let hits = 0;
beforeAll(async () => {
  server = createServer((_req, res) => {
    hits++;
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ openapi: "3.0.0", paths: { "/internal": {} } }));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
});
afterAll(() => void server.close());

describe("POST /api/account/api-spec: the address that is used", () => {
  it("never connects to a private address, even when the name looked public a moment before", async () => {
    const port = (server.address() as AddressInfo).port;
    const { req, res } = createMocks<NextApiRequest, NextApiResponse>({
      method: "POST",
      body: { target_url: "https://example.com", spec_url: `http://localhost:${port}/openapi.json` },
    });
    await handler(req, res);
    expect({ status: res._getStatusCode(), hits, saved }).toEqual({ status: 400, hits: 0, saved: [] });
  });
});
