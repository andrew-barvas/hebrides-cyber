// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { expect, it } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { checkedSectionHtml, loadReportChecked } from "./lookoutChecked";
import { checkedSummary } from "./lookoutCheckedText";

const scan = (id: string, host: string, created_at: string, over: object = {}) => ({ id, owner: "c1", status: "completed", target_url: `https://${host}/`, created_at, ...over });
const db = () =>
  fakeDb({
    monitored_targets: ["a.test", "b.test", "c.test"].map((h) => ({ id: h, owner: "c1", target_url: `https://${h}` })),
    scans: [
      scan("a1", "a.test", "2026-12-01T00:00:00Z"),
      scan("a2", "a.test", "2026-12-20T00:00:00Z"),
      scan("b1", "b.test", "2026-12-10T00:00:00Z"),
      scan("c0", "c.test", "2026-10-10T00:00:00Z"),
      scan("c1", "c.test", "2026-12-10T00:00:00Z", { status: "failed" }),
      scan("x", "c.test", "2026-12-10T00:00:00Z", { owner: "c2" }),
    ],
    scan_results: [
      { scan_id: "a1", results: { dns: { status: "error" } } },
      { scan_id: "a2", results: { dns: { status: "checked" }, extended: { deepTls: { status: "error" } } } },
      { scan_id: "b1", results: { dns: { status: "checked" } } },
    ],
  });
const load = (d: ReturnType<typeof fakeDb>) => loadReportChecked(d as unknown as SupabaseClient, "c1", "2026-11-25", "2026-12-25");

it("reads each site's latest scan in the period, and names sites with none", async () => {
  expect(await load(db())).toEqual({
    ok: true,
    sites: [
      { host: "a.test", scannedOn: "2026-12-20", gaps: [{ name: "Detailed encryption check", status: "error" }] },
      { host: "b.test", scannedOn: "2026-12-10", gaps: [] },
      { host: "c.test", scannedOn: null, gaps: [] },
    ],
  });
});

it("keeps a full scan's failed deep checks when a quick scan came after it", async () => {
  const d = db();
  d.tables.scans.push(scan("a3", "a.test", "2026-12-24T00:00:00Z"));
  d.tables.scan_results.push({ scan_id: "a3", results: { dns: { status: "error" } } });
  const got = await load(d);
  expect(got.ok && got.sites[0]).toEqual({ host: "a.test", scannedOn: "2026-12-24", gaps: [{ name: "DNS and email protection", status: "error" }, { name: "Detailed encryption check", status: "error" }] });
});

it.each(["monitored_targets", "scans", "scan_results"])("says so when %s can't be read, never that all was checked", async (table) => {
  const d = db();
  d.failing[table] = { message: "down" };
  expect(await load(d)).toEqual({ ok: false });
  d.failing = {};
});

it("draws only what wasn't checked, with the text escaped", async () => {
  const html = checkedSectionHtml(await load(db()));
  expect(html).toContain("Detailed encryption check (could not complete)");
  expect(html).toContain("Not scanned in this period");
  expect(html).not.toContain("b.test");
  expect(checkedSectionHtml({ ok: true, sites: [{ host: "<i>", scannedOn: null, gaps: [] }] })).toContain("&lt;i&gt;");
  expect(checkedSectionHtml({ ok: false })).toContain("couldn");
  expect(checkedSectionHtml(undefined)).toBe("");
});

it("only says no check failed when there were sites and none has a gap", () => {
  expect(checkedSummary({ sites: [{ host: "a", scannedOn: "2026-12-20", gaps: [] }] })).toMatch(/^None of the checks we ran/);
  expect(checkedSummary({ sites: [] })).toMatch(/no monitored sites now/);
  expect(checkedSummary({ sites: [{ host: "a", scannedOn: null, gaps: [] }] })).toMatch(/doesn't mean all is well/);
});
