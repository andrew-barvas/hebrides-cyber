import { describe, it, expect } from "vitest";
import type { Finding } from "./scanners";
import type { SupabaseClient } from "@supabase/supabase-js";
import { buildPublicProfile, isProfileSlug, loadLatestScanForProfile, newProfileSlug, renderBadgeSvg } from "./securityProfile";
import { memoryDb } from "./threatWatch/testDb";

const NOW = new Date("2026-11-14T12:00:00Z");
const f = (checkId: string): Finding => ({ checkId, severity: "high", title: "t", detail: "d" });
const all = { tls: true, dns: true, headers: true };

describe("buildPublicProfile", () => {
  it("lists only the practices that pass, and nothing about open problems", () => {
    const p = buildPublicProfile({ host: "shop.example", scan: { score: 82, checkedAt: "2026-11-10T00:00:00Z", findings: [f("dns.dmarc-missing"), f("exposure.env-file")], evaluated: all }, now: NOW });
    expect(p.passes.map((x) => x.key)).toEqual(["https", "modern-tls", "headers"]);
    expect(p.stale).toBe(false);
    expect(JSON.stringify(p)).not.toMatch(/dmarc|env-file|high/);
  });

  it("never claims a practice for an area the scan couldn't evaluate", () => {
    const p = buildPublicProfile({ host: "a.example", scan: { score: 90, checkedAt: "2026-11-13T00:00:00Z", findings: [], evaluated: { tls: true, dns: false } }, now: NOW });
    expect(p.passes.map((x) => x.key)).toEqual(["https", "modern-tls"]);
  });

  it("marks an old or missing scan as stale rather than showing it as current", () => {
    expect(buildPublicProfile({ host: "a.example", scan: { score: 90, checkedAt: "2026-09-01T00:00:00Z", findings: [], evaluated: all }, now: NOW }).stale).toBe(true);
    expect(buildPublicProfile({ host: "a.example", scan: null, now: NOW })).toMatchObject({ stale: true, score: null, passes: [] });
  });
});

describe("slugs and badge", () => {
  it("makes unguessable slugs the database will accept, and rejects anything else", () => {
    const s = newProfileSlug();
    expect(isProfileSlug(s)).toBe(true);
    expect(newProfileSlug()).not.toBe(s);
    for (const bad of ["short", "UPPERCASE12345", "../../etc/passwd", "a".repeat(40), 42]) expect(isProfileSlug(bad)).toBe(false);
  });

  it("shows the rating and score when current, and 'not checked recently' when stale", () => {
    const rating = { label: "Good", colour: "#4d7c0f" };
    expect(renderBadgeSvg({ score: 82, stale: false }, rating)).toContain("Good · 82/100");
    expect(renderBadgeSvg({ score: 82, stale: false }, rating)).toContain("#4d7c0f");
    const stale = renderBadgeSvg({ score: 82, stale: true }, rating);
    expect(stale).toContain("not checked recently");
    expect(stale).not.toContain("82");
  });
});

describe("loadLatestScanForProfile", () => {
  /** Answers the scans read, then the results read. */
  const db = (scans: unknown[], result: unknown) => {
    const query = (data: unknown): unknown => new Proxy({}, { get: (_t, key) => (key === "then" ? (resolve: (v: unknown) => void) => resolve({ data, error: null }) : () => query(data)) });
    return { from: (table: string) => query(table === "scans" ? scans : result) } as unknown as SupabaseClient;
  };
  const row = { owner: "o1", target_host: "a.example", slug: "s" };
  const scans = [
    { id: "other", target_url: "https://b.example", created_at: "2026-11-13T00:00:00Z" },
    { id: "s1", target_url: "https://a.example/", created_at: "2026-11-12T00:00:00Z" },
  ];
  const result = (dns: unknown) => ({ score: 90, created_at: "2026-11-12T00:01:00Z", results: { findings: [], tls: { status: "checked" }, dns, headers: { status: "error" } } });

  it("says which areas the host's latest scan could judge", async () => {
    expect(await loadLatestScanForProfile(db(scans, result({ status: "checked" })), row)).toEqual({
      score: 90,
      checkedAt: "2026-11-12T00:01:00Z",
      findings: [],
      evaluated: { tls: true, dns: true, headers: false },
    });
  });

  it("doesn't let a badge claim email protection when the DMARC lookup got no answer", async () => {
    const scan = await loadLatestScanForProfile(db(scans, result({ status: "checked", incompleteChecks: ["dns.dmarc-missing"] })), row);
    expect(scan!.evaluated.dns).toBe(false);
  });

  it("finds the site's scan however many newer scans the account has", async () => {
    const many = memoryDb({
      scans: [
        ...Array.from({ length: 60 }, (_, i) => ({ id: `n${i}`, owner: "o1", status: "completed", target_url: `https://site${i}.example`, created_at: `2026-11-13T00:00:${String(i).padStart(2, "0")}Z` })),
        { id: "s1", owner: "o1", status: "completed", target_url: "https://a.example/", created_at: "2026-11-12T00:00:00Z" },
      ],
      scan_results: [{ scan_id: "s1", ...result({ status: "checked" }) }],
    });
    expect((await loadLatestScanForProfile(many.client, row))?.score).toBe(90);
  });

  it.each(["scans", "scan_results"])("throws, rather than say the site wasn't checked, when %s can't be read", async (table) => {
    const db = memoryDb({ scans: [{ id: "s1", owner: "o1", status: "completed", target_url: "https://a.example/", created_at: "2026-11-12T00:00:00Z" }], scan_results: [] });
    db.fail({ table, op: "select", message: "down" });
    await expect(loadLatestScanForProfile(db.client, row)).rejects.toThrow(/down/);
  });

  it("is null when the host has no completed scan, or no stored result", async () => {
    expect(await loadLatestScanForProfile(db(scans.slice(0, 1), null), row)).toBeNull();
    expect(await loadLatestScanForProfile(db(scans, null), row)).toBeNull();
  });
});
