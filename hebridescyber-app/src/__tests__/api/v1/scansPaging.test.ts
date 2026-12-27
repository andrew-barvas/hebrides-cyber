// GET /api/v1/scans one page at a time, over an in-memory database: every scan
// once, even when several share a time or a new one arrives part-way.
import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { scanListSchema } from "@/lib/apiContract/schemas";
import { expectContract } from "@/lib/apiContract/testContract";
import { mintApiKey } from "@/lib/apiKeys";
import { memoryDb, type MemoryDb } from "@/lib/threatWatch/testDb";

const m = vi.hoisted(() => ({ db: null as MemoryDb | null }));
vi.mock("@/lib/supabaseAdmin", () => {
  const client = new Proxy({}, { get: (_t, prop) => (prop === "auth" ? { getUser: async () => ({ data: { user: null }, error: { message: "no" } }) } : (m.db!.client as unknown as Record<string | symbol, unknown>)[prop]) });
  return { getSupabaseAdmin: () => client, supabaseAdmin: client };
});

import handler from "@/pages/api/v1/scans";

const ME = "11111111-1111-4111-8111-111111111111";
const key = mintApiKey();
const uuid = (n: number) => `00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
// As Postgres sends it: microseconds and an offset. Scans 3 to 6 share a time.
const time = (n: number) => `2026-12-26T10:${String(n >= 3 && n <= 6 ? 3 : n).padStart(2, "0")}:00.123456+00:00`;
const scan = (n: number, over = {}) => ({ id: uuid(n), owner: ME, target_url: "https://a.example", status: "completed", created_at: time(n), scan_results: [{ score: n, summary: null }], ...over });

async function page(query: Record<string, string>) {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET", query, headers: { authorization: `Bearer ${key.plaintext}` } });
  await handler(req, res);
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  return { status: res.statusCode, body: res._getJSONData() as any };
}

beforeEach(() => {
  m.db = memoryDb({
    api_keys: [{ id: "k1", owner: ME, key_hash: key.key_hash, revoked_at: null, scopes: ["scans:read"] }],
    scans: [...Array.from({ length: 9 }, (_, i) => scan(i + 1)), scan(50, { owner: "someone-else" })],
  });
});

describe("GET /api/v1/scans, page by page", () => {
  it("returns every scan once, newest first, and ends with next_cursor null", async () => {
    const seen: string[] = [];
    let cursor: string | null = null;
    let pages = 0;
    do {
      const { status, body } = await page({ limit: "2", ...(cursor ? { cursor } : {}) });
      expect(status).toBe(200);
      expectContract(scanListSchema, body);
      seen.push(...body.scans.map((s: { scan_id: string }) => s.scan_id));
      cursor = body.next_cursor;
      if (++pages === 1) m.db!.rows("scans").push(scan(20)); // newer than page one: not repeated, not a shift
    } while (cursor && pages < 20);
    expect(seen).toEqual([9, 8, 7, 6, 5, 4, 3, 2, 1].map(uuid));
    expect(pages).toBe(5);
  });

  it("has no next page when the last one is exactly full", async () => {
    const { body } = await page({ limit: "9" });
    expect([body.count, body.next_cursor]).toEqual([9, null]);
  });

  it("refuses a cursor it didn't make, rather than starting again", async () => {
    const forged = (s: string) => Buffer.from(s).toString("base64url");
    for (const cursor of ["nonsense", "", forged("2026-12-26|x"), forged(`2026-99-99T99:99:99Z|${uuid(1)}`), forged(`x"),owner.eq.someone|${uuid(1)}`), forged(`${time(1)}|${uuid(1)},owner.eq.x`)]) {
      expect((await page({ cursor })).status, cursor).toBe(400);
    }
  });

  it("keeps a silly limit inside 1 to 100", async () => {
    expect((await page({ limit: "-5" })).body.count).toBe(1);
    expect((await page({ limit: "x" })).body.count).toBe(9);
    expect((await page({ limit: "2.7" })).body.count).toBe(2);
  });
});
