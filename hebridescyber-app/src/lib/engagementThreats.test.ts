// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { describe, expect, it } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { disagreementText, loadFindingThreats, loadTestResults, loadThreatCandidates, withCves } from "./engagementThreats";
import { buildSnapshot, type ThreatDraft } from "./threatWatch/catalogue";
import type { ExposureStatus } from "./threatWatch/transitions";

const client = (db: ReturnType<typeof fakeDb>) => db as unknown as SupabaseClient;
const ENG = { id: "e1", owner: "o1" };
const CVE = "CVE-2026-1111";

const snapshot = (slug: string, name: string, severity: "critical" | "high" | "medium", cves: string[]) =>
  buildSnapshot({ slug, name, severity, summary: "S", affectedText: "A", fixText: `Update ${name}`, mitigationText: null, blogSlug: null, disclosedAt: null, cves, rules: [], safeChecks: [], guidance: [], sources: [] } as unknown as ThreatDraft, { version: 1, publishedAt: "2026-12-01T00:00:00Z" });
const exposure = (id: string, over: Record<string, unknown> = {}) => ({
  id, owner: "o1", threat_id: "t1", asset_id: "a1", verdict: "exposed", confidence: "high", reason: "version_in_range", status: "open", check_error: null,
  evidence: { source: "web", observed: { product: "Widget", version: "1.2" }, ruleId: null, catalogueVersion: 1, observedAt: null },
  first_seen_at: "2026-12-02T00:00:00Z", last_checked_at: "2026-12-05T00:00:00Z", last_changed_at: "2026-12-02T00:00:00Z", ...over,
});
const finding = (id: string, over: Record<string, unknown> = {}) => ({ id, engagement_id: "e1", owner: "o1", host: "a.example", check_id: `manual:${id}`, title: "Old Widget", status: "confirmed", confirmed_at: "2026-12-06T00:00:00Z", cve_ids: [CVE], ...over });

const seeded = (over: Record<string, Array<Record<string, unknown>>> = {}) =>
  fakeDb({
    engagements: [{ id: "e1", owner: "o1", reference: "REF-1" }],
    engagement_scope_hosts: [
      { id: "s1", engagement_id: "e1", host: "a.example", included: true, removed_at: null, taken_out_at: null },
      { id: "s2", engagement_id: "e1", host: "left-out.example", included: false, removed_at: null, taken_out_at: null },
      { id: "s3", engagement_id: "e1", host: "taken-out.example", included: true, removed_at: null, taken_out_at: "2026-12-04T00:00:00Z" },
    ],
    engagement_findings: [],
    engagement_reports: [],
    engagement_report_items: [],
    threat_assets: [
      { id: "a1", owner: "o1", kind: "web_host", asset_key: "a.example", label: "a.example" },
      { id: "a2", owner: "o1", kind: "service", asset_key: "a.example:443/tcp", label: "a.example 443" },
      { id: "a3", owner: "o1", kind: "web_host", asset_key: "left-out.example", label: "left-out.example" },
      { id: "a4", owner: "o1", kind: "web_host", asset_key: "taken-out.example", label: "taken-out.example" },
      { id: "a5", owner: "o2", kind: "web_host", asset_key: "a.example", label: "someone else's" },
    ],
    threat_exposures: [exposure("x1")],
    threats: [
      { id: "t1", slug: "widget-flaw", current_version: 1 },
      { id: "t2", slug: "gadget-flaw", current_version: 1 },
    ],
    threat_versions: [
      { id: "v1", threat_id: "t1", version: 1, snapshot: snapshot("widget-flaw", "Widget flaw", "high", [CVE]) },
      { id: "v2", threat_id: "t2", version: 1, snapshot: snapshot("gadget-flaw", "Gadget flaw", "critical", ["CVE-2026-2222"]) },
    ],
    threat_cves: [
      { id: "c1", threat_id: "t1", cve_id: CVE, kev_date_added: "2026-12-01" },
      { id: "c2", threat_id: "t2", cve_id: "CVE-2026-2222", kev_date_added: null },
    ],
    ...over,
  });

describe("loadThreatCandidates", () => {
  it("gives the tester what is open on an in-scope system, with what was seen", async () => {
    const got = await loadThreatCandidates(client(seeded()), ENG);
    expect(got).toMatchObject({ ok: true, data: [{ host: "a.example", threat: { slug: "widget-flaw", exploited: true, cves: [CVE] }, verdict: "exposed", fix: "Update Widget flaw", listed: false }] });
    expect(got.ok && got.data[0].seen).toContain("Widget 1.2");
  });

  it("never lists a system left out, taken out, or on another account", async () => {
    const db = seeded({ threat_exposures: [exposure("x3", { asset_id: "a3" }), exposure("x4", { asset_id: "a4" }), exposure("x5", { asset_id: "a5", owner: "o2" })] });
    expect(await loadThreatCandidates(client(db), ENG)).toEqual({ ok: true, data: [] });
  });

  it("leaves out what is settled, not seen or couldn't be checked", async () => {
    const db = seeded({ threat_exposures: [exposure("x1", { status: "verified_fixed", verdict: "not_seen" }), exposure("x2", { status: "not_affected" }), exposure("x3", { verdict: "error" }), exposure("x4", { status: null, verdict: "not_seen" })] });
    expect(await loadThreatCandidates(client(db), ENG)).toEqual({ ok: true, data: [] });
  });

  it("puts exposed before possibly, then the worst first, and says which are already findings", async () => {
    const db = seeded({ threat_exposures: [exposure("x1", { verdict: "possibly_exposed", threat_id: "t2" }), exposure("x2"), exposure("x3", { threat_id: "t2", asset_id: "a2" })], engagement_findings: [finding("f1", { status: "draft" })] });
    const got = await loadThreatCandidates(client(db), ENG);
    expect(got.ok && got.data.map((l) => [l.exposureId, l.listed])).toEqual([["x3", false], ["x2", true], ["x1", false]]);
  });

  it("offers it again after its finding was withdrawn", async () => {
    const got = await loadThreatCandidates(client(seeded({ engagement_findings: [finding("f1", { status: "withdrawn" })] })), ENG);
    expect(got).toMatchObject({ data: [{ listed: false }] });
  });

  it.each(["engagement_scope_hosts", "engagement_findings", "threat_assets", "threat_exposures", "threats", "threat_cves", "threat_versions"])("says so when %s can't be read, never an empty list", async (table) => {
    const db = seeded();
    db.failing[table] = { message: "down" };
    expect(await loadThreatCandidates(client(db), ENG)).toMatchObject({ ok: false, error: { message: "down" } });
  });

  it("is empty before Threat Watch's tables exist", async () => {
    const db = seeded();
    db.failing.threat_assets = { code: "42P01", message: "no table" };
    expect(await loadThreatCandidates(client(db), ENG)).toEqual({ ok: true, data: [] });
  });
});

describe("loadFindingThreats", () => {
  const f = (over = {}) => ({ id: "f1", host: "a.example", cve_ids: [CVE], ...over });
  it("matches on the CVE and the system, not one of them", async () => {
    const db = client(seeded());
    const got = await loadFindingThreats(db, "o1", [f(), f({ id: "f2", host: "b.example" }), f({ id: "f3", cve_ids: ["CVE-2026-9999"] }), f({ id: "f4", cve_ids: [] })]);
    expect(got.ok && [...got.data]).toEqual([["f1", [{ slug: "widget-flaw", name: "Widget flaw", statusLabel: "Open" }]]]);
  });
  it("shows the status still open when the site and a service on it differ", async () => {
    for (const rows of [[exposure("x1"), exposure("x2", { asset_id: "a2", status: "verified_fixed" })], [exposure("x1", { status: "verified_fixed" }), exposure("x2", { asset_id: "a2" })]]) {
      const got = await loadFindingThreats(client(seeded({ threat_exposures: rows })), "o1", [f()]);
      expect(got.ok && got.data.get("f1")).toEqual([{ slug: "widget-flaw", name: "Widget flaw", statusLabel: "Open" }]);
    }
  });
  it("asks nothing when no finding has a CVE", async () => {
    const db = seeded();
    db.failing.threat_assets = { message: "down" };
    expect(await loadFindingThreats(client(db), "o1", [f({ cve_ids: [] })])).toEqual({ ok: true, data: new Map() });
    expect(await loadFindingThreats(client(db), "o1", [f()])).toMatchObject({ ok: false });
  });
});

describe("loadTestResults", () => {
  const args = { owner: "o1", assetKey: "a.example:443/tcp", cves: [CVE, "CVE-2026-3"], status: "open" as ExposureStatus };
  it("gives a confirmed finding on the same system, never a draft or a withdrawn one", async () => {
    const db = seeded({ engagement_findings: [finding("f1"), finding("f2", { status: "draft" }), finding("f3", { status: "withdrawn" }), finding("f4", { host: "b.example" }), finding("f5", { owner: "o2" }), finding("f6", { cve_ids: ["CVE-2026-9"] })] });
    expect(await loadTestResults(client(db), args)).toEqual({ ok: true, data: [{ engagementId: "e1", reference: "REF-1", title: "Old Widget", cves: [CVE], confirmedAt: "2026-12-06T00:00:00Z", retest: { status: "not_retested", at: null }, disagreement: null }] });
  });
  it("adds the retest once the report is published, not while it is a draft", async () => {
    const tables = (status: string, over = {}) => ({
      engagement_findings: [finding("f1")],
      engagement_reports: [{ id: "r1", engagement_id: "e1", owner: "o1", status }],
      engagement_report_items: [{ id: "i1", report_id: "r1", host: "a.example", check_id: "manual:f1", included: true, outcome: "confirmed", retest_status: "fixed", retested_at: "2026-12-20T00:00:00Z", ...over }],
    });
    expect(await loadTestResults(client(seeded(tables("draft"))), args)).toMatchObject({ data: [{ retest: { status: "not_retested" }, disagreement: null }] });
    const got = await loadTestResults(client(seeded(tables("published"))), args);
    expect(got).toMatchObject({ data: [{ retest: { status: "fixed", at: "2026-12-20T00:00:00Z" } }] });
    expect(got.ok && got.data[0].disagreement).toContain("still open here");
    // The report has the last word on what was really found.
    for (const over of [{ included: false }, { outcome: "false_positive" }, { check_id: "manual:other" }]) expect(await loadTestResults(client(seeded(tables("published", over))), args)).toEqual({ ok: true, data: [] });
  });
  it("only the newest test is held against the status", async () => {
    const db = seeded({ engagements: [{ id: "e1", owner: "o1", reference: "REF-1" }, { id: "e2", owner: "o1", reference: "REF-2" }], engagement_findings: [finding("f1"), finding("f2", { engagement_id: "e2", confirmed_at: "2026-12-20T00:00:00Z" })] });
    const got = await loadTestResults(client(db), { ...args, status: "verified_fixed" });
    expect(got.ok && got.data.map((t) => [t.reference, t.disagreement !== null])).toEqual([["REF-2", true], ["REF-1", false]]);
  });
  it("says so when it can't be read, and is empty before migration 195", async () => {
    const db = seeded({ engagement_findings: [finding("f1")] });
    db.failing.engagement_reports = { message: "down" };
    expect(await loadTestResults(client(db), args)).toMatchObject({ ok: false });
    db.failing.engagement_findings = { code: "42703", message: "no column" };
    expect(await loadTestResults(client(db), args)).toEqual({ ok: true, data: [] });
  });
});

describe("disagreementText", () => {
  it("speaks up only when both can't be right, or one waits on the other", () => {
    const said = (s: ExposureStatus | null, r: Parameters<typeof disagreementText>[1]) => disagreementText(s, r) !== null;
    expect([said("open", "fixed"), said("in_progress", "fixed"), said("patched_unverified", "fixed"), said("verified_fixed", "fixed")]).toEqual([true, true, false, false]);
    expect([said("open", "not_retested"), said("verified_fixed", "not_retested"), said("verified_fixed", "still_present"), said("no_longer_seen", "still_present"), said("not_affected", "not_retested")]).toEqual([false, true, true, true, true]);
    expect([said("open", "partly_fixed"), said("open", "could_not_retest"), said("verified_fixed", "partly_fixed")]).toEqual([false, false, true]);
  });
});

describe("withCves", () => {
  it("adds them by system and check, and fails rather than leave them out", async () => {
    const db = seeded({ engagement_findings: [finding("f1"), finding("f2", { status: "withdrawn" })] });
    const items = [{ host: "a.example", check_id: "manual:f1" }, { host: "a.example", check_id: "manual:f2" }, { host: "b.example", check_id: "manual:f1" }];
    const got = await withCves(client(db), "e1", items);
    expect(got.ok && got.data.map((i) => i.cve_ids)).toEqual([[CVE], [], []]);
    db.failing.engagement_findings = { message: "down" };
    expect(await withCves(client(db), "e1", items)).toMatchObject({ ok: false });
  });
});
