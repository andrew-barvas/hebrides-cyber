// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { expect, it } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { lastReportSectionHtml, loadLastReport } from "./lookoutLastReport";
import { outcomeText } from "./lookoutLastReportText";

const now = new Date("2026-12-25T10:00:00Z");
const THIS = { id: "r2", customer: "c1", period_end: "2026-12-25" };
const item = (check_id: string, over: object = {}) => ({ report_id: "r1", host: "a.test", check_id, severity: "high", title: check_id, priority: 1, included: true, ...over });
const seen = (check_id: string, resolved_at: string | null, over: object = {}) => ({ id: `f-${check_id}`, owner: "c1", target_host: "a.test", check_id, severity: "high", title: check_id, first_seen_at: "2026-11-01T00:00:00Z", resolved_at, ...over });
const published = (id: string, period_end: string, over: object = {}) => ({ id, customer: "c1", period_end, status: "acknowledged", ...over });
const db = (o: { reports?: object[]; items?: object[]; history?: object[]; triage?: object[] } = {}) =>
  fakeDb({
    lookout_reports: (o.reports ?? [published("r1", "2026-11-25"), published("r2", "2026-12-25")]) as Array<Record<string, unknown>>,
    lookout_report_items: (o.items ?? []) as Array<Record<string, unknown>>,
    finding_lifecycle: (o.history ?? []) as Array<Record<string, unknown>>,
    finding_triage: (o.triage ?? []) as Array<Record<string, unknown>>,
  });
const load = (d: ReturnType<typeof fakeDb>) => loadLastReport(d as unknown as SupabaseClient, THIS, now);

it("says what became of each finding in the report before", async () => {
  const got = await load(
    db({
      items: [item("fixed"), item("open"), item("accepted"), item("mistake"), item("gone"), item("left-out", { included: false })],
      history: [seen("fixed", "2026-12-10T08:00:00Z"), seen("open", null), seen("accepted", null), seen("mistake", null)],
      triage: ["accepted", "mistake"].map((c) => ({ id: `t-${c}`, owner: "c1", target_host: "a.test", check_id: c, state: c === "mistake" ? "false_positive" : "accepted_risk", reason: "private reason", expires_at: null, updated_at: "2026-12-01T00:00:00Z" })),
    }),
  );
  expect(got).toMatchObject({ ok: true, periodEnd: "2026-11-25" });
  const outcomes = got && got.ok ? Object.fromEntries(got.items.map((i) => [i.title, i.outcome])) : {};
  expect(outcomes).toEqual({ fixed: "fixed", open: "open", accepted: "accepted", mistake: "not_an_issue", gone: "not_checked" });
  expect(JSON.stringify(got)).not.toContain("private reason");
});

it("never calls a finding fixed because it has no record", () => {
  expect(outcomeText({ outcome: "not_checked", fixedOn: null })).toBe("Not checked since");
  expect(outcomeText({ outcome: "fixed", fixedOn: "2026-12-10" })).toBe("Fixed (10 Dec 2026)");
});

it("compares with the newest earlier report the customer was sent", async () => {
  const d = db({
    reports: [published("r0", "2026-10-25"), published("r1", "2026-11-25"), published("draft", "2026-12-01", { status: "draft" }), published("r2", "2026-12-25"), published("later", "2027-01-25"), published("other", "2026-12-02", { customer: "c2" })],
    items: [item("x"), item("old", { report_id: "r0" })],
  });
  expect(await load(d)).toMatchObject({ ok: true, periodEnd: "2026-11-25", items: [{ title: "x" }] });
});

it("has nothing to say about a first report, or an earlier one with no findings", async () => {
  expect(await load(db({ reports: [published("r2", "2026-12-25")] }))).toBeNull();
  expect(await load(db())).toBeNull();
});

it.each(["lookout_reports", "lookout_report_items", "finding_lifecycle", "finding_triage"])("says so when %s can't be read", async (table) => {
  const d = db({ items: [item("x")] });
  d.failing[table] = { message: "down" };
  expect(await load(d)).toEqual({ ok: false });
});

it("draws the section with the text escaped, and nothing when there is nothing", () => {
  const html = lastReportSectionHtml({ ok: true, periodEnd: "2026-11-25", items: [{ host: "a.test", title: "<b>x</b>", severity: "high", outcome: "open", fixedOn: null }] });
  expect(html).toContain("&lt;b&gt;x&lt;/b&gt;");
  expect(html).toContain("Still there");
  expect(lastReportSectionHtml(null)).toBe("");
  expect(lastReportSectionHtml(undefined)).toBe("");
  expect(lastReportSectionHtml({ ok: false })).toContain("couldn");
});
