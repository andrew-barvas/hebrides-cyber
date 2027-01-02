// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fakeSupabase, type FakeQuery, type FakeResult } from "./fakeSupabase";

const { viewMock } = vi.hoisted(() => ({ viewMock: vi.fn() }));
vi.mock("../findingsView", () => ({ loadFindingsView: viewMock }));

import { loadEvidenceFacts, summariseDevices } from "./evidence";
import { draftFromEvidence } from "./topics";

const NOW = new Date("2026-11-27T12:00:00Z");
const PC = { name: "PC", token_expires_at: "2027-06-01T00:00:00Z", posture: { items: [{ id: "firewall", state: "ok", detail: null }] } };

describe("summariseDevices", () => {
  it("is null with no active device", () => {
    expect(summariseDevices([], NOW)).toBeNull();
    expect(summariseDevices([{ ...PC, revoked_at: "2026-11-01", last_seen_at: null, patch_status: "passes", last_match: null }], NOW)).toBeNull();
  });

  it("counts reporting devices by status, leaving out stale and silent ones", () => {
    const d = summariseDevices(
      [
        { ...PC, revoked_at: null, last_seen_at: "2026-11-26T00:00:00Z", patch_status: "passes", last_match: { osEol: { state: "unsupported" } } },
        { ...PC, revoked_at: null, last_seen_at: "2026-11-27T00:00:00Z", patch_status: "fails", last_match: null },
        { ...PC, revoked_at: null, last_seen_at: "2026-11-25T00:00:00Z", patch_status: "at_risk", last_match: { osEol: null } },
        { ...PC, revoked_at: null, last_seen_at: "2026-11-25T00:00:00Z", patch_status: "unknown", last_match: null },
        { ...PC, revoked_at: null, last_seen_at: "2025-01-01T00:00:00Z", patch_status: "passes", last_match: null },
        { ...PC, revoked_at: null, last_seen_at: null, patch_status: "never_reported", last_match: null },
      ],
      NOW,
    );
    expect(d).toMatchObject({ total: 6, reporting: 4, passes: 1, atRisk: 1, fails: 1, unsupportedOs: 1, lastSeenAt: "2026-11-27T00:00:00Z" });
    expect(d?.settings?.checks["firewalls.host"]).toEqual([{ ok: 4, problem: 0, unknown: 2, names: [] }]);
  });
});

describe("loadEvidenceFacts", () => {
  let tables: Record<string, FakeResult>;
  const resolve = (q: FakeQuery) => tables[q.table] ?? { data: [] };

  it("counts the supplier register, and doesn't take one it can't read for an empty one", async () => {
    const row = { contract_terms: true, certificates: [], last_reviewed_on: "2026-06-01", next_review_on: "2027-06-01" };
    tables.suppliers = { data: [row, { ...row, contract_terms: null, last_reviewed_on: null, next_review_on: null, certificates: [{ name: "SOC 2", expiresOn: "2026-12-01" }] }] };
    const load = async () => (await loadEvidenceFacts(fakeSupabase(resolve).client, "o", NOW)).suppliers;
    expect(await load()).toEqual({ total: 2, reviewed: 1, covered: 1, overdue: 1, lastReviewOn: "2026-06-01" });
    tables.suppliers = { data: [] };
    expect(await load()).toBeNull();
    tables.suppliers = { error: { message: "timeout" } };
    expect(await load()).toBeNull();
  });

  beforeEach(() => {
    viewMock.mockReset().mockResolvedValue({
      ok: true,
      data: {
        rows: [
          { host: "acme.co.uk", checkId: "dns.dmarc-missing", title: "DMARC missing", knownExploited: false, triage: null },
          { host: "acme.co.uk", checkId: "headers.csp", title: "No CSP", knownExploited: false, triage: { state: "false_positive" } },
        ],
      },
    });
    tables = {
      latest_scans: {
        data: [
          { id: "s3", target_url: "https://acme.co.uk/", created_at: "2026-11-20T00:00:00Z" },
          { id: "s2", target_url: "https://acme.co.uk", created_at: "2026-11-01T00:00:00Z" },
          { id: "s1", target_url: "https://shop.acme.co.uk", created_at: "2026-10-01T00:00:00Z" },
          { id: "s0", target_url: "not a url", created_at: "2026-09-01T00:00:00Z" },
          { id: "s9", target_url: "https://lost.example", created_at: "2026-08-01T00:00:00Z" },
        ],
      },
      scan_results: {
        data: [
          { scan_id: "s3", score: 82, created_at: "2026-11-20T00:00:00Z", tls: "checked", dns: "checked", ports: "error", hibp: null },
          { scan_id: "s1", score: null, created_at: "2026-10-01T00:00:00Z", tls: "checked", dns: "error", ports: "checked", hibp: "checked" },
        ],
      },
      m365_tenants: { data: { last_checked_at: "2026-11-21T00:00:00Z" } },
      workspace_connections: { data: null },
      ce_self_assessment: { data: [{ question_key: "user-access.mfa", answer: "yes", updated_at: "2026-11-10T00:00:00Z" }] },
      agent_devices: { data: [{ ...PC, revoked_at: null, last_seen_at: "2026-11-26T00:00:00Z", patch_status: "passes", last_match: null }] },
      trust_documents: { data: [{ kind: "policy", title: "Infosec policy", uploaded_at: "2026-09-01T00:00:00Z", target_host: "acme.co.uk" }] },
      security_profiles: { data: [{ target_host: "acme.co.uk" }] },
    };
  });

  it("gathers every source, newest site first, using only each host's latest scan", async () => {
    const { client, calls } = fakeSupabase(resolve);
    const f = await loadEvidenceFacts(client, "owner-1", NOW);
    expect(f.findings).toEqual([{ host: "acme.co.uk", checkId: "dns.dmarc-missing", title: "DMARC missing", knownExploited: false }]);
    expect(f.sites).toEqual([
      { host: "acme.co.uk", lastScanAt: "2026-11-20T00:00:00Z", score: 82, evaluated: { tls: true, dns: true, ports: false, hibp: false } },
      { host: "shop.acme.co.uk", lastScanAt: "2026-10-01T00:00:00Z", score: null, evaluated: { tls: true, dns: false, ports: true, hibp: true } },
    ]);
    expect(f.m365CheckedAt).toBe("2026-11-21T00:00:00Z");
    expect(f.workspaceCheckedAt).toBeNull();
    expect(f.declared).toEqual([{ questionKey: "user-access.mfa", answer: "yes", updatedAt: "2026-11-10T00:00:00Z" }]);
    expect(f.devices?.reporting).toBe(1);
    expect(f.documents).toEqual([{ kind: "policy", title: "Infosec policy", uploadedAt: "2026-09-01T00:00:00Z", host: "acme.co.uk" }]);
    expect(f.profileHosts).toEqual(["acme.co.uk"]);
    // Every read is scoped to the caller.
    for (const q of calls.filter((c) => c.table !== "scan_results")) expect(q.filters).toContainEqual(["eq", "owner", "owner-1"]);
    expect(calls.find((c) => c.table === "scan_results")?.filters).toContainEqual(["in", "scan_id", ["s3", "s1", "s9"]]);
  });

  it("doesn't pass on a declared Yes to MFA when the list that could contradict it can't be read", async () => {
    tables.ce_profiles = { data: null, error: { message: "timeout" } };
    const f = await loadEvidenceFacts(fakeSupabase(resolve).client, "owner-1", NOW);
    expect(f.declared).toEqual([]);
    expect(f.cloud).toBeNull();
  });

  it("leaves out every source that can't be read, never treating a failure as clean", async () => {
    viewMock.mockRejectedValue(new Error("boom"));
    const err = { data: null, error: { message: "relation does not exist", code: "42P01" } };
    for (const t of Object.keys(tables)) tables[t] = err;
    const { client } = fakeSupabase(resolve);
    const f = await loadEvidenceFacts(client, "owner-1", NOW);
    expect(f).toEqual({ findings: [], sites: [], m365CheckedAt: null, cloud: null, workspaceCheckedAt: null, declared: [], devices: null, documents: [], profileHosts: [], suppliers: null });
  });

  it("drops a site whose results can't be read, and a findings view that says not ok", async () => {
    viewMock.mockResolvedValue({ ok: false, error: "x" });
    tables.scan_results = { data: null, error: { message: "x" } };
    const { client } = fakeSupabase(resolve);
    const f = await loadEvidenceFacts(client, "owner-1", NOW);
    expect(f.sites).toEqual([]);
    expect(f.findings).toEqual([]);
  });

  it.each([
    ["says not ok", () => viewMock.mockResolvedValue({ ok: false, error: "x" })],
    ["throws", () => viewMock.mockRejectedValue(new Error("x"))],
  ])("claims no clean check when only the findings can't be read (%s)", async (_how, breakView) => {
    breakView();
    const { client } = fakeSupabase(resolve);
    const f = await loadEvidenceFacts(client, "owner-1", NOW);
    // The scans, Microsoft 365 and devices were all read: without this they answered "Yes, we found no problems".
    for (const question of ["Is multi-factor authentication enforced for all users?", "Do you use SPF, DKIM and DMARC?", "Are remote access services such as RDP exposed to the internet?", "Is data encrypted in transit?"]) {
      expect(draftFromEvidence(question, { ...f, declared: [] }).status, question).toBe("needs_answer");
    }
    expect(f.devices?.reporting).toBe(1);
  });

  it("doesn't count DNS as checked when an email lookup got no answer", async () => {
    viewMock.mockResolvedValue({ ok: true, data: { rows: [] } });
    (tables.scan_results.data as Array<Record<string, unknown>>)[0].dnsIncomplete = ["dns.dkim-not-detected"];
    const { client } = fakeSupabase(resolve);
    const f = await loadEvidenceFacts(client, "owner-1", NOW);
    expect(f.sites[0].evaluated.dns).toBe(false);
    expect(draftFromEvidence("Do you use SPF, DKIM and DMARC?", f).status).toBe("needs_answer");
  });

  it("skips the results read with no completed scans", async () => {
    tables.latest_scans = { data: [] };
    const { client, calls } = fakeSupabase(resolve);
    await loadEvidenceFacts(client, "owner-1");
    expect(calls.some((c) => c.table === "scan_results")).toBe(false);
  });
});
