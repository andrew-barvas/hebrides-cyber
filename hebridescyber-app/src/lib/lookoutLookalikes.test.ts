import type { SupabaseClient } from "@supabase/supabase-js";
import { describe, expect, it } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { loadReportLookalikes, lookalikeSummarySentence, lookalikesForPeriod } from "./lookoutLookalikes";
import { renderLookoutReportHtml } from "./lookoutReportPdf";

const row = (domain: string, notified: string | null, firstSeen = "2025-01-01T00:00:00Z") => ({
  candidate_domain: domain, target_domain: "example.com", technique: "omission", first_seen_at: firstSeen, notified_at: notified,
});

describe("lookalikesForPeriod", () => {
  const rows = [
    row("exmple.com", "2026-11-10T08:00:00Z"),
    row("examp1e.com", "2026-11-19T23:00:00Z"),
    row("eexample.com", "2026-09-01T00:00:00Z"),
    row("example.co", null, "2026-11-05T00:00:00Z"),
  ];

  it("lists those our sweep spotted in the period, newest first, by spotted date not certificate date", () => {
    const s = lookalikesForPeriod(rows, "2026-11-01", "2026-11-19");
    expect(s.newInPeriod.map((l) => l.domain)).toEqual(["examp1e.com", "exmple.com", "example.co"]);
    expect(s.newInPeriod[1]).toMatchObject({ how: "a character removed", targetDomain: "example.com", spottedAt: "2026-11-10T08:00:00Z", certificateSeenAt: "2025-01-01T00:00:00Z" });
    expect(s.totalKnown).toBe(4);
  });

  it("says what the customer did about each, and nothing when they haven't", () => {
    const cases = [
      { ...row("reported.com", "2026-11-10T08:00:00Z"), case_status: "reported", reported_at: "2026-11-12T09:00:00Z" },
      { ...row("down.com", "2026-11-09T08:00:00Z"), case_status: "down", reported_at: null },
      { ...row("new.com", "2026-11-08T08:00:00Z"), case_status: "new", reported_at: null },
    ];
    const s = lookalikesForPeriod(cases, "2026-11-01", "2026-11-19");
    expect(s.newInPeriod.map((l) => l.standing)).toEqual(["You reported it on 2026-11-12", "You marked it as taken down", undefined]);
    const html = renderLookoutReportHtml({ report: { period_start: "2026-11-01", period_end: "2026-11-19", status: "published", summary: "", published_at: null, acknowledged_at: null }, items: [], gallery: [], lookalikes: { available: true, ...s } } as never);
    expect(html).toContain("You reported it on 2026-11-12");
    expect(html).not.toContain("undefined");
  });

  it("is empty outside the period", () => {
    expect(lookalikesForPeriod(rows, "2026-10-01", "2026-10-31").newInPeriod).toEqual([]);
  });
});

describe("loadReportLookalikes", () => {
  const load = (d: ReturnType<typeof fakeDb>) => loadReportLookalikes(d as unknown as SupabaseClient, "c1", "2026-11-01", "2026-11-19");
  const db = (swept_at: string) => fakeDb({ lookalike_domains: [], lookalike_domain_sweeps: [{ owner: "c1", target_domain: "example.com", swept_at }] });

  it("says when nobody looked, so an empty list isn't an all-clear", async () => {
    expect(await load(db("2026-11-10T00:00:00Z"))).toEqual({ available: true, newInPeriod: [], totalKnown: 0 });
    expect(await load(db("2026-10-10T00:00:00Z"))).toEqual({ available: true, newInPeriod: [], totalKnown: 0, notLooked: true });
    const d = db("2026-11-10T00:00:00Z");
    d.failing.lookalike_domain_sweeps = { message: "down" };
    expect(await load(d)).toMatchObject({ available: false, failed: true });
  });
});

describe("lookalikeSummarySentence", () => {
  it("names up to three, or says nothing when there are none", () => {
    const s = lookalikesForPeriod([row("a.com", "2026-11-02T00:00:00Z"), row("b.com", "2026-11-03T00:00:00Z"), row("c.com", "2026-11-04T00:00:00Z"), row("d.com", "2026-11-05T00:00:00Z")], "2026-11-01", "2026-11-30");
    expect(lookalikeSummarySentence(s)).toBe("We spotted 4 new lookalike domains of yours (d.com, c.com, b.com and others), a common setup for phishing your customers or staff.");
    expect(lookalikeSummarySentence({ newInPeriod: [] })).toBe("");
  });
});

describe("the PDF's lookalike section", () => {
  const base = {
    report: { period_start: "2026-11-01", period_end: "2026-11-19", status: "published" as const, summary: "", published_at: null, acknowledged_at: null },
    items: [],
    gallery: [],
  };

  it("lists new lookalikes, says when there were none, and is absent when the data isn't available", () => {
    const section = { available: true, ...lookalikesForPeriod([row("exmple.com", "2026-11-10T08:00:00Z")], "2026-11-01", "2026-11-19") };
    const html = renderLookoutReportHtml({ ...base, lookalikes: section });
    expect(html).toContain("Lookalike domains");
    expect(html).toContain("exmple.com");
    expect(html).toContain("1 lookalike domain known in all");
    expect(renderLookoutReportHtml({ ...base, lookalikes: { available: true, newInPeriod: [], totalKnown: 2 } })).toContain("No new lookalike domains of yours were spotted this period (2 known from before)");
    const unlooked = renderLookoutReportHtml({ ...base, lookalikes: { available: true, newInPeriod: [], totalKnown: 2, notLooked: true } });
    expect(unlooked).toContain("We didn't look for lookalike domains in this period");
    expect(unlooked).not.toContain("No new lookalike");
    expect(renderLookoutReportHtml({ ...base, lookalikes: { available: false, newInPeriod: [], totalKnown: 0 } })).not.toContain("Lookalike domains");
  });
});
