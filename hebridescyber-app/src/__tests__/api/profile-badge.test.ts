import { beforeEach, describe, expect, it, vi } from "vitest";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { fakeSupabase } from "@/lib/phishing/testFixtures";

const m = vi.hoisted(() => ({ from: null as unknown as (t: string) => unknown, limit: vi.fn() }));
vi.mock("@/lib/apiAuth", () => ({ supabaseAdmin: { from: (t: string) => m.from(t) } }));
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: m.limit, getClientIp: () => "203.0.113.5" }));

import handler from "@/pages/api/profile-badge/[slug]";
import { newProfileSlug } from "@/lib/securityProfile";

const SLUG = newProfileSlug();
let rows: Record<string, unknown>;

async function badge(slug: string, method: "GET" | "POST" = "GET") {
  const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method, query: { slug } });
  await handler(req, res);
  return res;
}

beforeEach(() => {
  m.limit.mockReset().mockResolvedValue({ allowed: true });
  const now = new Date().toISOString();
  rows = {
    security_profiles: { owner: "o1", target_host: "a.example", slug: SLUG },
    scans: [{ id: "s1", target_url: "https://a.example/", created_at: now }],
    scan_results: { score: 82, created_at: now, results: { findings: [], tls: { status: "checked" } } },
  };
  const { client } = fakeSupabase((c) => ({ data: rows[c.table] ?? null }));
  m.from = (t) => client.from(t);
});

describe("GET /api/profile-badge/[slug]", () => {
  it("draws the current score, cached for an hour, with or without .svg", async () => {
    for (const slug of [SLUG, `${SLUG}.svg`]) {
      const res = await badge(slug);
      expect(res._getStatusCode()).toBe(200);
      expect(res.getHeader("content-type")).toContain("image/svg+xml");
      expect(res.getHeader("cache-control")).toBe("public, max-age=3600");
      expect(res._getData()).toContain("82/100");
    }
  });

  it("claims no score when the site has no finished scan", async () => {
    rows.scans = [];
    expect((await badge(SLUG))._getData()).toContain("not checked recently");
  });

  it("is a 404 for an unknown or malformed slug, never a placeholder grade", async () => {
    rows.security_profiles = null;
    expect((await badge(SLUG))._getStatusCode()).toBe(404);
    expect((await badge("../x"))._getStatusCode()).toBe(404);
  });

  it("limits each address, and answers only GET", async () => {
    m.limit.mockResolvedValue({ allowed: false, retryAfterSeconds: 9 });
    const res = await badge(SLUG);
    expect([res._getStatusCode(), res.getHeader("retry-after")]).toEqual([429, "9"]);
    expect((await badge(SLUG, "POST"))._getStatusCode()).toBe(405);
  });
});
