import { beforeEach, describe, expect, it, vi } from "vitest";
import { fakeSupabase, has, type FakeCall, type FakeResult } from "../kitWatch/testFixtures";
import { threatDraftSchema, type ThreatDraft } from "./catalogue";
import {
  createDraft,
  draftFromRows,
  listThreatsForAdmin,
  loadThreatForAdmin,
  publishThreat,
  retireThreat,
  saveDraft,
  sortForAdmin,
  type ThreatListItem,
  type ThreatRow,
} from "./store";

const { auditMock } = vi.hoisted(() => ({ auditMock: vi.fn() }));
vi.mock("../audit", () => ({ logAuditEvent: auditMock }));

const ID = "11111111-1111-4111-8111-111111111111";

const row = (over: Partial<ThreatRow> = {}): ThreatRow => ({
  id: ID,
  slug: "nemesiis",
  name: "NemesIIS",
  status: "draft",
  severity: "critical",
  summary: "A flaw.",
  affected_text: ".NET Framework",
  fix_text: "Install the update.",
  mitigation_text: null,
  blog_slug: null,
  disclosed_at: "2026-12-08",
  published_at: null,
  retired_at: null,
  current_version: 0,
  origin: "curated",
  created_by: null,
  created_at: "2026-12-10T00:00:00Z",
  updated_at: "2026-12-10T00:00:00Z",
  ...over,
});

const draft = (over: Partial<ThreatDraft> = {}): ThreatDraft =>
  threatDraftSchema.parse({
    slug: "nemesiis",
    name: "NemesIIS",
    severity: "critical",
    summary: "A flaw.",
    affectedText: ".NET Framework",
    fixText: "Install the update.",
    cves: ["CVE-2026-142748"],
    rules: [],
    safeChecks: [],
    guidance: [{ kind: "fix", text: "Install it" }],
    sources: [{ kind: "nvd", url: "https://nvd.nist.gov/vuln/detail/CVE-2026-142748", title: "NVD" }],
    ...over,
  });

/** Answers the reads loadThreatForAdmin makes, for a threat in the given state. */
function catalogue(threat: ThreatRow | null, extra: (c: FakeCall) => FakeResult | undefined = () => undefined) {
  return fakeSupabase((c) => {
    const special = extra(c);
    if (special) return special;
    if (c.op !== "select") return { data: [{ id: ID }] };
    switch (c.table) {
      case "threats":
        return { data: threat };
      case "threat_cves":
        return { data: [{ cve_id: "CVE-2026-142748", kev_date_added: "2026-12-09", kev_ransomware: true, epss: 0.99, epss_percentile: 0.99, public_exploit_seen_at: null, intel_refreshed_at: null }] };
      case "threat_match_rules":
        return { data: [{ rule: { bogus: true }, position: 0 }] };
      case "threat_guidance":
        return {
          data: [
            { kind: "after_patch", position: 0, text: "Check", link_url: null },
            { kind: "fix", position: 0, text: "Install it", link_url: null },
          ],
        };
      case "threat_sources":
        return { data: [{ kind: "nvd", url: "https://nvd.nist.gov/vuln/detail/CVE-2026-142748", title: "NVD", retrieved_at: null }] };
      default:
        return { data: [] };
    }
  });
}

beforeEach(() => {
  auditMock.mockReset();
});

describe("draftFromRows", () => {
  it("rebuilds the draft and drops a stored rule that no longer validates", () => {
    const d = draftFromRows(row(), {
      cves: [{ cve_id: "CVE-1", kev_date_added: null, kev_ransomware: null, epss: null, epss_percentile: null, public_exploit_seen_at: null, intel_refreshed_at: null }],
      rules: [{ rule: { nope: 1 }, position: 0 }],
      safeChecks: [{ check_key: "b", position: 1 }, { check_key: "a", position: 0 }],
      guidance: [],
      sources: [],
    });
    expect(d).toMatchObject({ slug: "nemesiis", cves: ["CVE-1"], rules: [], safeChecks: ["a", "b"] });
  });
});

describe("sortForAdmin", () => {
  const item = (over: Partial<ThreatListItem>): ThreatListItem => ({
    id: "x",
    slug: "x",
    name: "x",
    status: "draft",
    severity: "high",
    origin: "kev_auto",
    current_version: 0,
    published_at: null,
    retired_at: null,
    updated_at: "2026-12-01T00:00:00Z",
    created_at: "2026-12-01T00:00:00Z",
    cves: [],
    kevDateAdded: null,
    sources: [],
    score: null,
    exploited: false,
    ...over,
  });
  it("puts drafts first by newest KEV date, then published, then retired", () => {
    const sorted = sortForAdmin([
      item({ slug: "retired", status: "retired", retired_at: "2026-12-05" }),
      item({ slug: "old-kev", kevDateAdded: "2026-12-01" }),
      item({ slug: "pub", status: "published", published_at: "2026-12-02" }),
      item({ slug: "new-kev", kevDateAdded: "2026-12-11" }),
    ]);
    expect(sorted.map((s) => s.slug)).toEqual(["new-kev", "old-kev", "pub", "retired"]);
  });
});

describe("loadThreatForAdmin and listThreatsForAdmin", () => {
  it("loads a threat with its children, and reports a missing one or a missing migration", async () => {
    const loaded = await loadThreatForAdmin(catalogue(row()).client, ID);
    expect(loaded.ok && loaded.draft.guidance.map((g) => g.kind)).toEqual(["after_patch", "fix"]);
    expect(await loadThreatForAdmin(catalogue(null).client, ID)).toMatchObject({ ok: false, status: 404 });
    const missing = fakeSupabase(() => ({ error: { code: "42P01", message: "relation does not exist" } }));
    expect(await loadThreatForAdmin(missing.client, ID)).toMatchObject({ ok: false, status: 503 });
    const childFails = catalogue(row(), (c) => (c.table === "threat_versions" ? { error: { message: "boom" } } : undefined));
    expect(await loadThreatForAdmin(childFails.client, ID)).toMatchObject({ ok: false, status: 500, error: "boom" });
  });

  it("lists threats with their CVEs and newest KEV date", async () => {
    const threats = [{ ...row(), threat_cves: [{ cve_id: "CVE-2", kev_date_added: "2026-12-01" }, { cve_id: "CVE-1", kev_date_added: "2026-12-09" }], threat_sources: [{ kind: "vendor", url: "https://msrc.microsoft.com/a" }, { kind: "cisa", url: "https://www.cisa.gov/kev" }] }];
    const sb = fakeSupabase((c) => ({ data: c.table === "threat_advisory_facts" ? [{ cve_id: "CVE-1", feed: "msrc", score: "9.8", exploited: false }] : threats }));
    const listed = await listThreatsForAdmin(sb.client);
    expect(listed.ok && listed.threats[0]).toMatchObject({ cves: ["CVE-1", "CVE-2"], kevDateAdded: "2026-12-09", sources: ["CISA", "Microsoft"], score: 9.8, exploited: true });
    // The list still loads when the vendor details can't be read, and says so.
    const noFacts = await listThreatsForAdmin(fakeSupabase((c) => (c.table === "threat_advisory_facts" ? { error: { message: "down" } } : { data: threats })).client);
    expect(noFacts.ok && [noFacts.threats[0].score, noFacts.factsNote]).toEqual([null, "The advisory details couldn't be read: down"]);
    expect(await listThreatsForAdmin(fakeSupabase(() => ({ error: { message: "x" } })).client)).toMatchObject({ ok: false, status: 500 });
  });
});

describe("createDraft and saveDraft", () => {
  it("creates a curated draft, writes its children and audits threat.drafted", async () => {
    const sb = fakeSupabase((c) => (c.table === "threats" ? { data: { id: ID } } : { data: [] }));
    expect(await createDraft(sb.client, draft(), "admin-1")).toEqual({ ok: true, id: ID });
    expect(sb.calls[0]).toMatchObject({ table: "threats", op: "insert", values: { status: "draft", origin: "curated", created_by: "admin-1", slug: "nemesiis" } });
    expect(sb.calls.find((c) => c.table === "threat_cves" && c.op === "insert")?.values).toEqual([{ threat_id: ID, cve_id: "CVE-2026-142748" }]);
    expect(sb.calls.find((c) => c.table === "threat_guidance" && c.op === "insert")?.values).toEqual([{ threat_id: ID, kind: "fix", position: 0, text: "Install it", link_url: null }]);
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "threat.drafted", actorId: "admin-1", metadata: expect.objectContaining({ source: "admin" }) }));
  });

  it("answers 409 for a slug that is taken", async () => {
    const sb = fakeSupabase(() => ({ error: { code: "23505", message: "duplicate" } }));
    expect(await createDraft(sb.client, draft(), "admin-1")).toMatchObject({ ok: false, status: 409 });
  });

  it("keeps CVE rows still listed (and their intel), removes dropped ones and adds new ones", async () => {
    const sb = fakeSupabase((c) => {
      if (c.table === "threats") return { data: { id: ID } };
      if (c.table === "threat_cves" && c.op === "select") return { data: [{ cve_id: "CVE-2026-142748" }, { cve_id: "CVE-2026-1111" }] };
      return { data: [] };
    });
    expect(await saveDraft(sb.client, ID, draft({ cves: ["CVE-2026-142748", "CVE-2026-2222"] }))).toEqual({ ok: true, id: ID });
    const del = sb.calls.find((c) => c.table === "threat_cves" && c.op === "delete")!;
    expect(has(del, "in", "cve_id", ["CVE-2026-1111"])).toBe(true);
    expect(sb.calls.find((c) => c.table === "threat_cves" && c.op === "insert")?.values).toEqual([{ threat_id: ID, cve_id: "CVE-2026-2222" }]);
    expect(sb.calls.filter((c) => c.op === "delete").map((c) => c.table)).toEqual(["threat_cves", "threat_match_rules", "threat_safe_checks", "threat_guidance", "threat_sources"]);
  });

  it("refuses to change the slug once published, since it is the public page's address", async () => {
    for (const status of ["published", "retired"] as const) {
      const sb = catalogue(row({ status, current_version: 1 }));
      expect(await saveDraft(sb.client, ID, draft({ slug: "renamed" }))).toMatchObject({ ok: false, status: 409, error: expect.stringContaining("public page") });
      expect(sb.calls.every((c) => c.op === "select")).toBe(true);
    }
    expect(await saveDraft(catalogue(row({ status: "published", current_version: 1 })).client, ID, draft({ name: "New name" }))).toMatchObject({ ok: true });
    expect(await saveDraft(catalogue(row()).client, ID, draft({ slug: "renamed" }))).toMatchObject({ ok: true });
  });

  it("answers 404 for an unknown threat and surfaces a child write failure", async () => {
    expect(await saveDraft(fakeSupabase(() => ({ data: null })).client, ID, draft())).toMatchObject({ ok: false, status: 404 });
    const sb = fakeSupabase((c) => (c.table === "threats" ? { data: { id: ID } } : c.table === "threat_sources" && c.op === "insert" ? { error: { message: "bad url" } } : { data: [] }));
    expect(await saveDraft(sb.client, ID, draft())).toMatchObject({ ok: false, status: 500, error: "bad url" });
  });
});

describe("publishThreat", () => {
  const now = new Date("2026-12-14T10:00:00Z");

  it("writes version 1 as an immutable snapshot, publishes, and audits threat.published", async () => {
    const sb = catalogue(row());
    const out = await publishThreat(sb.client, ID, "admin-1", "First version", { now });
    expect(out).toMatchObject({ ok: true, version: 1 });
    const ins = sb.calls.find((c) => c.table === "threat_versions" && c.op === "insert")!;
    expect(ins.values).toMatchObject({ threat_id: ID, version: 1, published_by: "admin-1", change_note: "First version", snapshot: { version: 1, slug: "nemesiis", rules: [] } });
    const upd = sb.calls.find((c) => c.table === "threats" && c.op === "update")!;
    expect(upd.values).toMatchObject({ status: "published", current_version: 1, published_at: now.toISOString(), retired_at: null });
    expect(has(upd, "eq", "current_version", 0)).toBe(true);
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "threat.published", metadata: expect.objectContaining({ version: 1 }) }));
  });

  it("publishes a later version as threat.updated and keeps the first publish date", async () => {
    const sb = catalogue(row({ status: "published", current_version: 2, published_at: "2026-12-09T00:00:00Z" }));
    expect(await publishThreat(sb.client, ID, null, null, { now, source: "starter" })).toMatchObject({ ok: true, version: 3 });
    expect(sb.calls.find((c) => c.table === "threats" && c.op === "update")?.values).toMatchObject({ current_version: 3, published_at: "2026-12-09T00:00:00Z" });
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "threat.updated", metadata: expect.objectContaining({ source: "starter" }) }));
  });

  it("refuses an incomplete draft without writing a version", async () => {
    const sb = catalogue(row({ summary: "" }));
    const out = await publishThreat(sb.client, ID, "admin-1", null);
    expect(out).toMatchObject({ ok: false, status: 400 });
    expect(sb.calls.some((c) => c.table === "threat_versions" && c.op === "insert")).toBe(false);
  });

  it("answers 409 when another publish took the version or moved the threat on", async () => {
    const taken = catalogue(row(), (c) => (c.table === "threat_versions" && c.op === "insert" ? { error: { code: "23505", message: "dup" } } : undefined));
    expect(await publishThreat(taken.client, ID, "a", null)).toMatchObject({ ok: false, status: 409 });
    const moved = catalogue(row(), (c) => (c.table === "threats" && c.op === "update" ? { data: [] } : undefined));
    expect(await publishThreat(moved.client, ID, "a", null)).toMatchObject({ ok: false, status: 409 });
    const failed = catalogue(row(), (c) => (c.table === "threats" && c.op === "update" ? { error: { message: "down" } } : undefined));
    expect(await publishThreat(failed.client, ID, "a", null)).toMatchObject({ ok: false, status: 500 });
    expect(await publishThreat(catalogue(null).client, ID, "a", null)).toMatchObject({ ok: false, status: 404 });
    expect(auditMock).not.toHaveBeenCalled();
  });
});

describe("retireThreat", () => {
  it("retires a published threat and audits it", async () => {
    const sb = fakeSupabase(() => ({ data: { slug: "nemesiis", current_version: 2 } }));
    expect(await retireThreat(sb.client, ID, "admin-1", "Superseded")).toEqual({ ok: true, id: ID });
    expect(has(sb.calls[0], "eq", "status", "published")).toBe(true);
    expect(auditMock).toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ action: "threat.retired", metadata: { slug: "nemesiis", version: 2, reason: "Superseded" } }));
  });

  it("refuses anything that isn't published", async () => {
    expect(await retireThreat(fakeSupabase(() => ({ data: null })).client, ID, "a", null)).toMatchObject({ ok: false, status: 409 });
    expect(await retireThreat(fakeSupabase(() => ({ error: { message: "x" } })).client, ID, "a", null)).toMatchObject({ ok: false, status: 500 });
  });
});
