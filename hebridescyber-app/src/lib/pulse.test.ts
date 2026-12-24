import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const m = vi.hoisted(() => ({ view: vi.fn(), gate: vi.fn() }));
vi.mock("./findingsView", async (o) => ({ ...(await o<typeof import("./findingsView")>()), loadFindingsView: m.view }));
vi.mock("./planAccess", async (o) => ({ ...(await o<typeof import("./planAccess")>()), planGate: m.gate }));

import { createFakeDb, type FakeDb } from "./assetRegister/testFakeDb";
import type { FindingRow } from "./findingsView";
import { attentionList, countCertificates, countFindings, countSites, loadPulse, type PulseParts } from "./pulse";

const now = new Date("2026-12-24T09:00:00Z");
const daysFrom = (n: number) => new Date(now.getTime() + n * 86_400_000).toISOString();
const ME = "me";

const finding = (over: Partial<FindingRow> = {}): FindingRow =>
  ({ key: "k", host: "shop.example", checkId: "c", severity: "low", triage: null, knownExploited: false, slaState: null, status: null, ...over }) as unknown as FindingRow;
const triaged = finding({ severity: "critical", knownExploited: true, triage: { state: "accepted_risk", reason: "r", expiresAt: null } });

const viewOf = (rows: FindingRow[], over: Record<string, unknown> = {}) => ({ ok: true, data: { available: true, detailComplete: true, truncated: false, slaEnabled: false, rows, detailByHost: new Map(), ...over } });

function seed(): FakeDb {
  return createFakeDb({
    monitored_targets: [
      { id: "t1", owner: ME, target_url: "https://shop.example" },
      { id: "t2", owner: ME, target_url: "http://SHOP.example/" },
      { id: "t3", owner: ME, target_url: "https://old.example" },
      { id: "t9", owner: "other", target_url: "https://theirs.example" },
    ],
    scans: [
      { id: "s1", owner: ME, status: "completed", target_url: "https://shop.example", created_at: daysFrom(-3), scan_results: [{ tls: { status: "checked", certificateExpiresAt: daysFrom(-1) } }] },
      { id: "s2", owner: ME, status: "completed", target_url: "https://shop.example", created_at: daysFrom(-1), scan_results: { tls: { status: "checked", certificateExpiresAt: daysFrom(10) } } },
      { id: "s3", owner: ME, status: "completed", target_url: "https://old.example", created_at: daysFrom(-40), scan_results: [{ tls: { status: "checked", certificateExpiresAt: daysFrom(300) } }] },
      { id: "s4", owner: ME, status: "failed", target_url: "https://old.example", created_at: daysFrom(-1), scan_results: [] },
    ],
    asset_inventory: [
      { id: "a1", owner: ME, hostname: "Shop.example" },
      { id: "a2", owner: ME, hostname: "dev.shop.example" },
      { id: "a9", owner: "other", hostname: "theirs.example" },
    ],
    finding_lifecycle: [{ id: "f1", owner: ME, resolved_at: null }],
    uptime_monitors: [],
    threat_exposures: [
      { id: "e1", owner: ME, verdict: "exposed", status: "open" },
      { id: "e2", owner: ME, verdict: "exposed", status: "risk_accepted" },
      { id: "e3", owner: ME, verdict: "possibly_exposed", status: "open" },
      { id: "e9", owner: "other", verdict: "exposed", status: "open" },
    ],
    engagements: [{ id: "g1", owner: ME, state: "closed" }, { id: "g9", owner: "other", state: "in_window" }],
  });
}

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  m.view.mockReset().mockResolvedValue(viewOf([finding()]));
  m.gate.mockReset().mockResolvedValue("ok");
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("counting", () => {
  it("counts a site once however it is written, and only other hosts as found", () => {
    expect(countSites(new Set(["a.example", "b.example"]), new Set(["a.example"]), ["A.example", "c.example", "C.example"])).toEqual({ monitored: 2, checkedRecently: 1, notChecked: 1, foundNotMonitored: 1 });
  });

  it("leaves accepted findings out, and gives no overdue count without deadlines", () => {
    const rows = [triaged, finding({ severity: "critical", slaState: "breached" }), finding({ severity: "high", knownExploited: true, status: "in_progress" })];
    expect(countFindings(rows, { slaEnabled: true, complete: true })).toEqual({ open: 2, critical: 1, high: 1, knownExploited: 1, overdue: 1, inProgress: 1, complete: true });
    expect(countFindings(rows, { slaEnabled: false, complete: false })).toMatchObject({ overdue: null, complete: false });
  });

  it("works out certificate days now, with the limits on the right side", () => {
    const hosts = new Set(["gone", "soon", "edge", "later", "none", "bad"]);
    const at = new Map([["gone", now.toISOString()], ["soon", daysFrom(1)], ["edge", daysFrom(30)], ["later", daysFrom(31)], ["bad", "nonsense"]]);
    expect(countCertificates(hosts, at, now)).toEqual({ expired: 1, expiringSoon: 2, unknown: 2 });
  });
});

describe("attentionList", () => {
  const all: PulseParts = {
    sites: { monitored: 3, checkedRecently: 2, notChecked: 1, foundNotMonitored: 0 },
    findings: { open: 9, critical: 2, high: 3, knownExploited: 1, overdue: 1, inProgress: 0, complete: true },
    certificates: { expired: 1, expiringSoon: 1, unknown: 0 },
    uptime: { down: 1, monitored: 2 },
    threats: { exposed: 1 },
    tests: null,
    couldNotCheck: [],
  };
  it("keeps the documented order", () => {
    expect(attentionList(all).map((i) => i.key)).toEqual(["exploited", "threats", "certs_expired", "sites_down", "overdue", "critical", "certs_expiring", "sites_not_checked", "high"]);
  });
  it("lists nothing for a zero or a section that wasn't read", () => {
    expect(attentionList({ ...all, sites: { ...all.sites!, notChecked: 0 }, findings: null, certificates: null, uptime: null, threats: { exposed: 0 } })).toEqual([]);
  });
});

describe("loadPulse", () => {
  it("sums the whole estate from the newest scan of each site, and only this account's", async () => {
    const pulse = await loadPulse(seed().client, ME, now);
    expect(pulse.sites).toEqual({ monitored: 2, checkedRecently: 1, notChecked: 1, foundNotMonitored: 1 });
    // s2 is newer than s1, so the certificate is renewed; old.example's scan is too old to rely on.
    expect(pulse.certificates).toEqual({ expired: 0, expiringSoon: 1, unknown: 1 });
    expect(pulse.threats).toEqual({ exposed: 1 });
    expect(pulse.findings).toMatchObject({ open: 1, complete: true });
    expect(pulse).toMatchObject({ uptime: null, tests: null, couldNotCheck: [], generatedAt: now.toISOString() });
  });

  it("names what it couldn't read and never shows it as zero", async () => {
    const db = seed();
    for (const t of ["monitored_targets", "uptime_monitors", "threat_exposures", "engagements"]) db.failures[t] = { message: "down" };
    m.view.mockResolvedValue({ ok: false, error: "no" });
    const pulse = await loadPulse(db.client, ME, now);
    expect(pulse).toMatchObject({ sites: null, findings: null, certificates: null, uptime: null, threats: null, tests: null, attention: [] });
    expect([...pulse.couldNotCheck].sort()).toEqual(["certificates", "findings", "sites", "tests", "threats", "uptime"]);
  });

  it("says so when the findings list was cut short", async () => {
    const db = seed();
    db.tables.finding_lifecycle.push({ id: "f2", owner: ME, resolved_at: null });
    expect((await loadPulse(db.client, ME, now)).findings).toMatchObject({ open: 1, complete: false });
  });

  it("leaves Threat Watch out when it's off or not on the plan, and flags a plan it couldn't check", async () => {
    m.gate.mockResolvedValue("denied");
    expect(await loadPulse(seed().client, ME, now)).toMatchObject({ threats: null, couldNotCheck: [] });
    m.gate.mockResolvedValue("error");
    expect(await loadPulse(seed().client, ME, now)).toMatchObject({ threats: null, couldNotCheck: ["threats"] });
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect(await loadPulse(seed().client, ME, now)).toMatchObject({ threats: null, couldNotCheck: [] });
  });

  it("counts outages and tests under way once the account has them", async () => {
    const db = seed();
    db.tables.uptime_monitors.push({ id: "u1", owner: ME, last_status: "down" }, { id: "u2", owner: ME, last_status: "seems_down" });
    db.tables.engagements.push({ id: "g2", owner: ME, state: "in_window" });
    expect(await loadPulse(db.client, ME, now)).toMatchObject({ uptime: { down: 1, monitored: 2 }, tests: { active: 1 } });
  });
});
