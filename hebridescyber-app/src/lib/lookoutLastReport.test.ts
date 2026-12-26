// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { beforeEach, expect, it, vi } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";

const { fixReport } = vi.hoisted(() => ({ fixReport: vi.fn() }));
vi.mock("./threatWatch/fixReport", () => ({ loadFixReport: fixReport }));

import { lastReportSectionHtml, loadLastReport } from "./lookoutLastReport";
import { outcomeText } from "./lookoutLastReportText";

const now = new Date("2026-12-25T10:00:00Z");
const THIS = { id: "r2", customer: "c1", period_end: "2026-12-25" };
const item = (check_id: string, over: object = {}) => ({ report_id: "r1", host: "a.test", check_id, severity: "high", title: check_id, priority: 1, included: true, ...over });
const seen = (check_id: string, resolved_at: string | null, over: object = {}) => ({ id: `f-${check_id}`, owner: "c1", target_host: "a.test", check_id, severity: "high", title: check_id, first_seen_at: "2026-11-01T00:00:00Z", last_seen_at: "2026-12-20T00:00:00Z", resolved_at, ...over });
const published = (id: string, period_end: string, over: object = {}) => ({ id, customer: "c1", period_end, status: "acknowledged", ...over });
const db = (o: { reports?: object[]; items?: object[]; history?: object[]; triage?: object[] } = {}) =>
  fakeDb({
    lookout_reports: (o.reports ?? [published("r1", "2026-11-25"), published("r2", "2026-12-25")]) as Array<Record<string, unknown>>,
    lookout_report_items: (o.items ?? []) as Array<Record<string, unknown>>,
    finding_lifecycle: (o.history ?? []) as Array<Record<string, unknown>>,
    finding_triage: (o.triage ?? []) as Array<Record<string, unknown>>,
  });
const load = (d: ReturnType<typeof fakeDb>) => loadLastReport(d as unknown as SupabaseClient, THIS, now);

beforeEach(() => {
  fixReport.mockReset().mockResolvedValue(null);
});

it("follows up a threat from Threat Watch's own record, not from scans", async () => {
  const exposure = (exposureId: string, state: string, over: object = {}) => ({ exposureId, verdict: "exposed", timeline: { state, verifiedAt: null }, checkFailingSince: null, lastCheckedAt: "2026-12-24T00:00:00Z", ...over });
  fixReport.mockResolvedValue({ ok: true, threats: [{ assets: [exposure("a", "fixed", { timeline: { state: "fixed", verifiedAt: "2026-12-10T08:00:00Z" } }), exposure("b", "open", { verdict: "possibly_exposed" })] }] });
  const d = db({ items: ["threat:a", "threat:b", "threat:gone", "scan"].map((c) => item(c)), history: [seen("scan", null)] });
  expect(await outcomesOf(d)).toEqual({ "threat:a": "fixed", "threat:b": "possible", "threat:gone": "not_checked", scan: "open" });
  expect(await load(d)).toMatchObject({ items: [{ fixedOn: "2026-12-10" }, {}, {}, {}] });
  expect(outcomeText({ outcome: "possible", fixedOn: null })).toBe("Still possibly exposed");
  fixReport.mockResolvedValue({ ok: false });
  expect(await load(d)).toEqual({ ok: false });
});

it("doesn't read Threat Watch when the last report had no threats", async () => {
  await load(db({ items: [item("x")], history: [seen("x", null)] }));
  expect(fixReport).not.toHaveBeenCalled();
});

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

const outcomesOf = async (d: ReturnType<typeof fakeDb>) => {
  const got = await load(d);
  return got && got.ok ? Object.fromEntries(got.items.map((i) => [i.title, i.outcome])) : got;
};

it("only says still there when something has looked since the last report", async () => {
  const d = db({ items: [item("stale"), item("seen")], history: [seen("stale", null, { last_seen_at: "2026-11-25T09:00:00Z" }), seen("seen", null)] });
  expect(await outcomesOf(d)).toEqual({ stale: "not_checked", seen: "open" });
});

it("keeps a snoozed finding open, and says when one doesn't apply", async () => {
  const d = db({
    items: [item("snoozed"), item("na")],
    history: [seen("snoozed", null), seen("na", null)],
    triage: [["snoozed", "snoozed"], ["na", "not_applicable"]].map(([c, state]) => ({ id: `t-${c}`, owner: "c1", target_host: "a.test", check_id: c, state, reason: "", expires_at: state === "snoozed" ? "2027-01-10T00:00:00Z" : null, updated_at: "2026-12-01T00:00:00Z" })),
  });
  expect(await outcomesOf(d)).toEqual({ snoozed: "open", na: "not_applicable" });
});

it("doesn't call a duplicate fixed when the same issue is still reported under another name", async () => {
  const at = "2026-12-10T08:00:00Z";
  const d = db({
    items: [item("nuclei.finding:deprecated-tls"), item("nuclei.finding:other"), item("nuclei.finding:unknown", { host: "b.test" })],
    history: [seen("nuclei.finding:deprecated-tls", at), seen("nuclei.finding:other", at), seen("tls.weak-protocol", null), seen("nuclei.finding:unknown", "2026-12-11T08:00:00Z", { target_host: "b.test" }), seen("x", null, { target_host: "b.test" })],
  });
  d.tables.scans = [{ id: "s1", owner: "c1", status: "completed", target_url: "https://a.test/", created_at: at }];
  d.tables.scan_results = [{ scan_id: "s1", findings: [{ checkId: "tls.weak-protocol", corroboratedBy: [{ tool: "nuclei", checkId: "nuclei.finding:deprecated-tls", title: "t" }] }] }];
  expect(await outcomesOf(d)).toEqual({ "nuclei.finding:deprecated-tls": "open", "nuclei.finding:other": "fixed", "nuclei.finding:unknown": "fixed" });
  d.failing.scan_results = { message: "down" };
  expect(await load(d)).toEqual({ ok: false });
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
