import { beforeEach, describe, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({
  enabled: true,
  result: { ok: true, value: [] } as { ok: true; value: unknown[] } | { ok: false; error: string },
  adminUsed: false,
}));

vi.mock("@/lib/supabaseClient", () => {
  const q: Record<string, unknown> = {};
  for (const m of ["select", "eq", "not"]) q[m] = () => q;
  q.order = () => Promise.resolve({ data: [{ slug: "cyber-brief-2026-12-18", published_at: "2026-12-18T07:00:00Z" }] });
  return { supabase: { from: () => q } };
});
vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: { marker: "admin" } }));
const exploited = vi.hoisted(() => ({ enabled: false, result: { ok: true, value: null } as { ok: boolean; value?: unknown; error?: string } }));
vi.mock("@/lib/threatWatch/exploitedPublic", async (original) => ({
  ...(await original<typeof import("@/lib/threatWatch/exploitedPublic")>()),
  exploitedListEnabled: () => Promise.resolve(exploited.enabled),
  allExploitedLinks: () => Promise.resolve(exploited.result),
}));
vi.mock("@/lib/threatWatch/publicAdvisories", () => ({
  publicAdvisoriesEnabled: (client: { marker?: string }) => {
    state.adminUsed = client?.marker === "admin";
    return Promise.resolve(state.enabled);
  },
  listPublicAdvisories: () => Promise.resolve(state.result),
}));

import sitemap from "./sitemap";

beforeEach(() => {
  state.enabled = true;
  state.adminUsed = false;
  state.result = {
    ok: true,
    value: [
      { slug: "nemesiis", status: "published", versionPublishedAt: "2026-12-14T00:00:00Z", cves: [{ cveId: "CVE-2026-1" }] },
      { slug: "old-one", status: "retired", versionPublishedAt: "2026-11-01T00:00:00Z", cves: [] },
    ],
  };
});

const urls = async () => (await sitemap()).map((e) => e.url);

describe("sitemap", () => {
  it("lists /threats and every published and retired advisory, dated by its latest version, through the service role", async () => {
    const entries = await sitemap();
    const byUrl = new Map(entries.map((e) => [e.url, e]));
    expect(byUrl.has("https://www.hebridescyber.co.uk/threats")).toBe(true);
    expect(byUrl.get("https://www.hebridescyber.co.uk/threats/nemesiis")?.lastModified).toBe("2026-12-14T00:00:00Z");
    expect(byUrl.get("https://www.hebridescyber.co.uk/threats/old-one")?.lastModified).toBe("2026-11-01T00:00:00Z");
    expect(byUrl.has("https://www.hebridescyber.co.uk/blog/cyber-brief-2026-12-18")).toBe(true);
    expect(state.adminUsed).toBe(true);
  });

  it("lists CISA's entries while that list is on, except one our advisory covers", async () => {
    exploited.enabled = true;
    exploited.result = { ok: true, value: [{ cveId: "CVE-2026-1", dateAdded: "2026-12-16" }, { cveId: "CVE-2026-10001", dateAdded: "2026-12-18" }] };
    const cves = async () => (await sitemap()).filter((e) => e.url.includes("/threats/cve-")).map((e) => [e.url, e.lastModified]);
    expect(await cves()).toEqual([["https://www.hebridescyber.co.uk/threats/cve-2026-10001", "2026-12-18"]]);
    exploited.result = { ok: false, error: "down" };
    expect(await cves()).toEqual([]);
    exploited.enabled = false;
  });

  it("lists no advisories when switched off or when the read fails, and keeps everything else", async () => {
    const before = (await urls()).filter((u) => !u.includes("/threats"));
    state.enabled = false;
    const off = await urls();
    expect(off.filter((u) => u.includes("/threats"))).toEqual([]);
    expect(off).toEqual(before);
    state.enabled = true;
    state.result = { ok: false, error: "boom" };
    expect((await urls()).filter((u) => u.includes("/threats"))).toEqual([]);
  });
});
