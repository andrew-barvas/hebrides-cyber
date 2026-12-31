// What a customer's key would be shown about their own penetration tests. Every
// kind of thing they must never see is put in the data, then looked for.
import { beforeEach, describe, expect, it } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { fakeDb, type FakeDb } from "@/__tests__/helpers/fakeDb";
import { engagementFindingsSchema } from "./apiContract/schemas";
import { loadApiEngagement, loadApiEngagements, loadApiFindings } from "./engagementApi";

const E1 = "e1000000-0000-4000-8000-000000000001";
const E2 = "e2000000-0000-4000-8000-000000000002";
const REPORT = "b1000000-0000-4000-8000-000000000001";
const CVSS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";

const finding = (id: string, over: object = {}) => ({
  id: `HIDDEN-finding-${id}`, engagement_id: E1, owner: "ann", source: "manual", host: "a.example", check_id: `manual:${id}`, area: "ATHZ", severity: "high", cvss_vector: CVSS,
  title: `Title ${id}`, evidence: "HIDDEN evidence", business_impact: "", remediation: `Fix ${id}`, attack_refs: [], status: "confirmed", withdrawn_reason: null, scan_id: "HIDDEN-scan",
  found_at: "2026-12-02T09:00:00Z", confirmed_at: "2026-12-02T10:00:00Z", confirmed_by: "HIDDEN-staff", created_by: "HIDDEN-staff", ...over,
});
const item = (id: string, over: object = {}) => ({
  ...finding(id), id: `HIDDEN-item-${id}`, report_id: REPORT, included: true, priority: 1, outcome: "confirmed", analyst_note: "HIDDEN note", retest_status: "not_retested", retested_at: null, ...over,
});

let db: FakeDb;
const client = () => db as unknown as SupabaseClient;
beforeEach(() => {
  db = fakeDb({
    engagements: [
      {
        id: E1, owner: "ann", reference: "HC-1", state: "in_window", window_start: "2026-12-01T00:00:00Z", window_end: "2026-12-05T00:00:00Z", created_at: "2026-11-01T00:00:00Z", closed_at: null, aborted_at: null, coverage_lists: ["web"],
        created_by: "HIDDEN-staff", approved_by: "HIDDEN-staff", details_changed_by: "HIDDEN-staff", contract_document_ref: "HIDDEN-contract", abort_reason: "HIDDEN reason",
      },
      { id: E2, owner: "bob", reference: "HIDDEN-other", state: "reported", created_at: "2026-11-02T00:00:00Z" },
    ],
    engagement_findings: [
      finding("one", { severity: "medium", cve_ids: ["CVE-2026-12345"] }), finding("two", { severity: "critical", cvss_vector: null }),
      finding("draft", { status: "draft", title: "HIDDEN draft" }), finding("gone", { status: "withdrawn", title: "HIDDEN withdrawn", withdrawn_reason: "HIDDEN why" }),
      finding("bob", { engagement_id: E2, owner: "bob", title: "HIDDEN other account" }),
    ],
    engagement_reports: [{ id: REPORT, engagement_id: E1, owner: "ann", status: "draft", summary: "HIDDEN summary", published_at: null, created_by: "HIDDEN-staff" }],
    engagement_report_items: [item("one", { severity: "medium", title: "HIDDEN report draft" })],
    engagement_scope_hosts: [
      { id: "HIDDEN-s1", engagement_id: E1, host: "b.example", included: true, removed_at: null, added_by: "HIDDEN-staff", trust_group: "HIDDEN-group" },
      { id: "HIDDEN-s2", engagement_id: E1, host: "a.example", included: true, removed_at: null, added_by: "HIDDEN-staff" },
      { id: "HIDDEN-s3", engagement_id: E1, host: "old.example", included: false, removed_at: null, added_by: "HIDDEN-staff" },
      { id: "HIDDEN-s5", engagement_id: E1, host: "out.example", included: false, removed_at: null, taken_out_at: "2026-12-03T10:00:00Z", taken_out_reason: "HIDDEN-reason" },
      { id: "HIDDEN-s4", engagement_id: E1, host: "HIDDEN-removed.example", included: true, removed_at: "2026-11-05T00:00:00Z" },
    ],
    engagement_scope_versions: [
      { engagement_id: E1, version: 1, kind: "authorised", host: null, created_at: "2026-12-01T10:00:00Z", approved_by: "HIDDEN-staff" },
      { engagement_id: E1, version: 2, kind: "added", host: "a.example", created_at: "2026-12-04T10:00:00Z", asked_by: "HIDDEN-staff" },
    ],
    engagement_coverage: [
      { engagement_id: E1, area: "ATHZ", status: "in_progress", note: "HIDDEN working note", updated_by: "HIDDEN-staff" },
      { engagement_id: E1, area: "BUSL", status: "not_applicable", note: "There is no process to test", updated_by: "HIDDEN-staff" },
    ],
    engagement_activity: [{ id: "HIDDEN-act", engagement_id: E1, host: "a.example", description: "HIDDEN unshared work", shared_at: null }],
    engagement_secrets: [{ id: "HIDDEN-sec", engagement_id: E1, label: "HIDDEN test login", secret: "HIDDEN password" }],
    engagement_messages: [{ id: "HIDDEN-msg", engagement_id: E1, body: "HIDDEN message" }],
    engagement_retests: [], engagement_retest_items: [],
    engagement_fix_dates: [
      { id: "HIDDEN-d1", engagement_id: E1, host: "a.example", check_id: "manual:one", due_on: "2099-01-10", note: "HIDDEN reason to move", from_team: true, proposed_by: "HIDDEN-staff", created_at: "2026-12-03T00:00:00Z", agreed_at: "2026-12-04T00:00:00Z" },
      { id: "HIDDEN-d2", engagement_id: E1, host: "a.example", check_id: "manual:two", due_on: "2099-02-02", note: "", from_team: true, proposed_by: "HIDDEN-staff", created_at: "2026-12-03T00:00:00Z", agreed_at: null },
    ],
    engagement_finding_work: [], finding_lifecycle: [], finding_triage: [],
  });
});

const publish = () => {
  Object.assign(db.tables.engagement_reports[0], { status: "published", published_at: "2026-12-10T00:00:00Z" });
  Object.assign(db.tables.engagements[0], { state: "reported" });
  db.tables.engagement_report_items = [
    item("one", { severity: "medium", retest_status: "fixed", retested_at: "2026-12-20T00:00:00Z" }),
    item("two", { severity: "critical", cvss_vector: null }),
    item("left-out", { included: false, title: "HIDDEN left out" }),
    item("unproved", { outcome: "not_confirmed", title: "HIDDEN not confirmed" }),
    item("false", { outcome: "false_positive", title: "HIDDEN false positive" }),
  ];
  db.tables.engagement_retests = [
    { id: "HIDDEN-r1", engagement_id: E1, status: "done", customer_note: "HIDDEN customer note", authorised_by_name: "HIDDEN signer", answer: "HIDDEN answer", answered_by: "HIDDEN-staff", requested_at: "2026-12-15T00:00:00Z", tested_at: "2026-12-20T00:00:00Z", authorised_until: "2027-01-14T00:00:00Z" },
  ];
  db.tables.engagement_retest_items = [{ retest_id: "HIDDEN-r1", item_id: "HIDDEN-item-one", result: "fixed", note: "HIDDEN retest note" }];
};

const everything = async () => {
  const [list, one, findings] = await Promise.all([loadApiEngagements(client(), "ann"), loadApiEngagement(client(), "ann", E1), loadApiFindings(client(), "ann", E1)]);
  if (!list.ok || !one.ok || !findings.ok) throw new Error("a read failed");
  return { list: list.data, one: one.data, findings: findings.data };
};

describe("what a key is shown", () => {
  it.each([["during the test", () => undefined], ["once the report is published", publish]])("never includes anything internal, %s", async (_when, arrange) => {
    arrange();
    const shown = await everything();
    expect(shown.findings).toHaveLength(2);
    expect(JSON.stringify(shown)).not.toMatch(/HIDDEN/);
  });

  it("names each field, so a new column can't add itself", async () => {
    const { list, one, findings } = await everything();
    expect(Object.keys(list[0]).sort()).toEqual(["aborted_at", "closed_at", "created_at", "findings", "id", "paused", "reference", "report_published_at", "state", "window_end", "window_start"]);
    expect(Object.keys(one!).sort()).toEqual([...Object.keys(list[0]), "coverage", "retests", "scope"].sort());
    expect(Object.keys(findings![0]).sort()).toEqual(["area", "cves", "cvss", "fix_by", "found_at", "host", "remediation", "retest", "severity", "status", "title"]);
  });
});

describe("the list", () => {
  it("has the account's own engagements with counts of confirmed findings", async () => {
    const { list } = await everything();
    expect(list).toEqual([
      {
        id: E1, reference: "HC-1", state: "in_window", window_start: "2026-12-01T00:00:00Z", window_end: "2026-12-05T00:00:00Z", created_at: "2026-11-01T00:00:00Z", closed_at: null, aborted_at: null, paused: false, report_published_at: null,
        findings: { total: 2, open: 2, critical: 1, high: 0, medium: 1, low: 0, info: 0 },
      },
    ]);
  });

  it("counts a finding a retest showed fixed as not open", async () => {
    publish();
    expect((await everything()).list[0]).toMatchObject({ report_published_at: "2026-12-10T00:00:00Z", findings: { total: 2, open: 1 } });
  });

  it("is newest first", async () => {
    db.tables.engagements.push({ id: "e3000000-0000-4000-8000-000000000003", owner: "ann", reference: "HC-3", state: "booked", created_at: "2026-12-20T00:00:00Z" });
    expect((await everything()).list.map((e) => e.reference)).toEqual(["HC-3", "HC-1"]);
  });
});

describe("one engagement", () => {
  it("adds scope, coverage with the reason only for an area that doesn't apply, and retests", async () => {
    publish();
    const { one } = await everything();
    expect(one!.scope).toEqual({ in_scope: ["a.example", "b.example"], out_of_scope: ["old.example"], taken_out: [{ host: "out.example", at: "2026-12-03T10:00:00Z" }], changes: [{ host: "a.example", change: "added", at: "2026-12-04T10:00:00Z" }] });
    expect(one!.coverage).toHaveLength(12);
    expect(one!.coverage.find((c) => c.area === "ATHZ")).toEqual({ list: "web", area: "ATHZ", name: "Access control", status: "in_progress", reason: null });
    expect(one!.coverage.find((c) => c.area === "BUSL")).toMatchObject({ status: "not_applicable", reason: "There is no process to test" });
    expect(one!.retests).toEqual([{ status: "done", requested_at: "2026-12-15T00:00:00Z", tested_at: "2026-12-20T00:00:00Z", findings: 1, fixed: 1 }]);
  });

  it("someone else's is the same nothing as one that doesn't exist", async () => {
    for (const id of [E2, "e9000000-0000-4000-8000-000000000009"]) {
      expect(await loadApiEngagement(client(), "ann", id)).toEqual({ ok: true, data: null });
      expect(await loadApiFindings(client(), "ann", id)).toEqual({ ok: true, data: null });
    }
  });
});

describe("the findings", () => {
  it("come worst first, with area, score and the agreed date only", async () => {
    const { findings } = await everything();
    expect(findings).toEqual([
      { host: "a.example", title: "Title two", severity: "critical", cvss: null, area: { id: "ATHZ", name: "Access control" }, cves: [], status: "open", fix_by: null, found_at: "2026-12-02T09:00:00Z", remediation: "Fix two", retest: { status: "not_retested", tested_at: null } },
      // Named even when it is the only one with any, in the shape the API promises.
      { host: "a.example", title: "Title one", severity: "medium", cvss: { version: "3.1", score: 9.8, vector: CVSS }, area: { id: "ATHZ", name: "Access control" }, cves: ["CVE-2026-12345"], status: "open", fix_by: "2099-01-10", found_at: "2026-12-02T09:00:00Z", remediation: "Fix one", retest: { status: "not_retested", tested_at: null } },
    ]);
  });

  it("say which version of CVSS a score is, in the shape the API promises", async () => {
    const four = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
    db.tables.engagement_findings[0].cvss_vector = four;
    const { findings } = await everything();
    expect(findings!.find((f) => f.title === "Title one")!.cvss).toEqual({ version: "4.0", score: 9.3, vector: four });
    expect(engagementFindingsSchema.safeParse({ findings, next_cursor: null }).success).toBe(true);
  });

  it("say what the retest found, and are open again when a later scan sees it", async () => {
    publish();
    expect((await everything()).findings![1]).toMatchObject({ status: "fixed", retest: { status: "fixed", tested_at: "2026-12-20T00:00:00Z" } });
    for (const row of [db.tables.engagement_report_items[0], db.tables.engagement_findings[0]]) row.check_id = "headers.hsts";
    db.tables.finding_lifecycle = [{ id: "l1", owner: "ann", target_host: "a.example", check_id: "headers.hsts", first_seen_at: "2026-12-24T00:00:00Z", last_seen_at: "2026-12-25T00:00:00Z", resolved_at: null }];
    expect((await everything()).findings![1]).toMatchObject({ status: "open", retest: { status: "fixed" } });
  });
});

describe("a failed read", () => {
  it.each(["engagements", "engagement_reports", "engagement_findings"])("of %s is a failure everywhere, never an empty answer", async (table) => {
    db.failing[table] = { message: "down" };
    for (const read of [loadApiEngagements(client(), "ann"), loadApiEngagement(client(), "ann", E1), loadApiFindings(client(), "ann", E1)]) expect((await read).ok).toBe(false);
  });

  it.each(["engagement_scope_hosts", "engagement_coverage"])("of %s fails the engagement", async (table) => {
    db.failing[table] = { message: "down" };
    expect((await loadApiEngagement(client(), "ann", E1)).ok).toBe(false);
  });

  it("of the retests, the report or the fix dates fails too", async () => {
    publish();
    db.failing.engagement_retests = { message: "down" };
    expect((await loadApiEngagement(client(), "ann", E1)).ok).toBe(false);
    db.failing = { engagement_report_items: { message: "down" } };
    expect((await loadApiFindings(client(), "ann", E1)).ok).toBe(false);
    db.failing = { engagement_fix_dates: { message: "down" } };
    expect((await loadApiFindings(client(), "ann", E1)).ok).toBe(false);
  });
});
