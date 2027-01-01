import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const m = vi.hoisted(() => ({ view: vi.fn(), gate: vi.fn() }));
vi.mock("./findingsView", async (o) => ({ ...(await o<typeof import("./findingsView")>()), loadFindingsView: m.view }));
vi.mock("./planAccess", async (o) => ({ ...(await o<typeof import("./planAccess")>()), planGate: m.gate }));

import { createFakeDb, type FakeDb } from "./assetRegister/testFakeDb";
import type { FindingRow } from "./findingsView";
import { attentionList, countCertificates, countFindings, countSites, countThreats, countUptime, loadPulse, type PulseParts } from "./pulse";
import type { PulseScope } from "./pulseTags";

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
    expect(countFindings(rows, { slaEnabled: true, complete: true })).toEqual({ open: 2, critical: 1, high: 1, info: 0, knownExploited: 1, overdue: 1, inProgress: 1, accepted: 1, setAside: 0, complete: true });
    const snoozed = finding({ triage: { state: "snoozed", reason: "r", expiresAt: null } as never });
    expect(countFindings([snoozed, finding({ severity: "info" })], { slaEnabled: false, complete: true })).toMatchObject({ open: 1, info: 1, accepted: 0, setAside: 1 });
    expect(countFindings(rows, { slaEnabled: false, complete: false })).toMatchObject({ overdue: null, complete: false });
  });

  it("works out certificate days now, with the limits on the right side", () => {
    const hosts = new Set(["gone", "soon", "edge", "later", "none", "bad"]);
    const at = new Map([["gone", now.toISOString()], ["soon", daysFrom(1)], ["edge", daysFrom(30)], ["later", daysFrom(31)], ["bad", "nonsense"]]);
    expect(countCertificates(hosts, at, now)).toEqual({ expired: 1, expiringSoon: 2, unknown: 2 });
  });
});

describe("figures that could pass for none", () => {
  it("takes only a recent reading as now", () => {
    const old = daysFrom(-60);
    expect(countUptime([{ last_status: "up", last_checked_at: daysFrom(0) }, { last_status: "up", last_checked_at: old }, { last_status: "down", last_checked_at: old }, { last_status: "paused", last_checked_at: daysFrom(0) }, { last_status: "up", last_checked_at: null }], now)).toEqual({ down: 0, monitored: 5, notKnown: 4 });
  });

  it("keeps exposures that are possible, accepted, unconfirmed or unreadable apart from fixed ones", () => {
    const e = (verdict: string, status: string | null) => ({ verdict, status });
    expect(countThreats([e("exposed", "open"), e("exposed", "patched_unverified"), e("exposed", "risk_accepted"), e("possibly_exposed", "open"), e("error", null), e("exposed", "verified_fixed"), e("possibly_exposed", "not_affected"), e("not_seen", null)])).toEqual({ exposed: 1, unsettled: 4 });
  });

  it("says when the fix deadlines couldn't be read", async () => {
    m.view.mockResolvedValue(viewOf([finding()], { deadlinesUnread: true }));
    const pulse = await loadPulse(seed().client, ME, now);
    expect(pulse.findings).toMatchObject({ open: 1, overdue: null });
    expect(pulse.couldNotCheck).toContain("deadlines");
  });
});

describe("attentionList", () => {
  const all: PulseParts = {
    sites: { monitored: 3, checkedRecently: 2, notChecked: 1, foundNotMonitored: 0 },
    findings: { open: 9, critical: 2, high: 3, info: 0, knownExploited: 1, overdue: 1, inProgress: 0, accepted: 0, setAside: 0, complete: true },
    certificates: { expired: 1, expiringSoon: 1, unknown: 0 },
    uptime: { down: 1, monitored: 2, notKnown: 0 },
    threats: { exposed: 1, unsettled: 0 },
    tests: null,
    change: null,
    timeToFix: null,
    assets: null,
    couldNotCheck: [],
  };
  it("keeps the documented order", () => {
    expect(attentionList(all).map((i) => i.key)).toEqual(["exploited", "threats", "certs_expired", "sites_down", "overdue", "critical", "certs_expiring", "sites_not_checked", "high"]);
  });
  it("lists nothing for a zero or a section that wasn't read", () => {
    expect(attentionList({ ...all, sites: { ...all.sites!, notChecked: 0 }, findings: null, certificates: null, uptime: null, threats: { exposed: 0, unsettled: 2 } })).toEqual([]);
  });
});

describe("loadPulse", () => {
  it("sums the whole estate from the newest scan of each site, and only this account's", async () => {
    const pulse = await loadPulse(seed().client, ME, now);
    expect(pulse.sites).toEqual({ monitored: 2, checkedRecently: 1, notChecked: 1, foundNotMonitored: 1 });
    // s2 is newer than s1, so the certificate is renewed; old.example's scan is too old to rely on.
    expect(pulse.certificates).toEqual({ expired: 0, expiringSoon: 1, unknown: 1 });
    expect(pulse.threats).toEqual({ exposed: 1, unsettled: 2 });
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

  describe("change, time to fix and assets", () => {
    const life = (id: string, firstSeen: number, resolved: number | null, over: Record<string, unknown> = {}) => ({
      id, owner: ME, target_host: "shop.example", check_id: id, severity: "high", title: id, first_seen_at: daysFrom(firstSeen), resolved_at: resolved === null ? null : daysFrom(resolved), ...over,
    });
    const history = () => {
      const db = seed();
      db.tables.finding_triage = [{ id: "x", owner: ME, target_host: "shop.example", check_id: "wrong", state: "false_positive", reason: "r", expires_at: null }];
      db.tables.finding_lifecycle = [
        life("new", -2, null, { severity: "critical" }),
        life("old", -20, null),
        life("fixed-this-week", -9, -3),
        life("fixed-last-month", -40, -30),
        life("fixed-long-ago", -200, -120),
        life("wrong", -1, null),
        life("theirs", -1, null, { owner: "other" }),
      ];
      return db;
    };

    it("counts what was found and fixed in the last seven days, and names each one", async () => {
      const { change } = await loadPulse(history().client, ME, now);
      expect(change).toMatchObject({ since: daysFrom(-7), found: 1, fixed: 1 });
      expect(change!.events.map((e) => [e.kind, e.checkId])).toEqual([["found", "new"], ["fixed", "fixed-this-week"]]);
    });

    describe("findings that came back after a fix", () => {
      const back = (check_id: string, found: number, over: Record<string, unknown> = {}, item: Record<string, unknown> = {}) => ({
        id: `log-${check_id}-${found}`, owner: ME, action: "finding.reopened", created_at: daysFrom(found),
        metadata: { count: 1, items: [{ owner: ME, host: "shop.example", check_id, first_seen_at: daysFrom(-20), resolved_at: daysFrom(found - 2), found_at: daysFrom(found), ...item }] }, ...over,
      });
      const world = (...logs: Record<string, unknown>[]) => {
        const db = history();
        db.tables.audit_logs = logs;
        return db;
      };

      it("counts each one still open once, with when it went and when it was back", async () => {
        const { cameBack, change } = await loadPulse(world(back("old", -6), back("old", -2)).client, ME, now);
        expect(cameBack).toEqual({ count: 1, items: [{ host: "shop.example", checkId: "old", severity: "high", title: "old", goneAt: daysFrom(-4), backAt: daysFrom(-2) }] });
        expect(change).toMatchObject({ found: 1, fixed: 1 });
      });

      it("leaves out one fixed since, a false positive, an old return, another account's and anything else in the log", async () => {
        const db = world(back("fixed-this-week", -5), back("wrong", -1), back("old", -9), back("new", -1, { owner: "other" }), back("new", -1, { action: "finding.triaged" }), back("new", -1, {}, { owner: "other" }));
        expect((await loadPulse(db.client, ME, now)).cameBack).toEqual({ count: 0, items: [] });
      });

      it("looks back as far as the rest of the change does, and keeps to the tag", async () => {
        const db = world(back("old", -9));
        expect((await loadPulse(db.client, ME, now, { changeDays: 30 })).cameBack?.count).toBe(1);
        const scope = { hasHost: () => false, hasAsset: () => false, hasThreatAsset: () => false } as unknown as PulseScope;
        expect((await loadPulse(db.client, ME, now, { changeDays: 30, scope })).cameBack?.count).toBe(0);
      });

      it("is named when the log can't be read, and the rest of the change still shows", async () => {
        const db = world(back("old", -2));
        db.failures.audit_logs = { message: "down" };
        expect(await loadPulse(db.client, ME, now)).toMatchObject({ cameBack: null, couldNotCheck: ["cameBack"], change: { found: 1, fixed: 1 } });
      });
    });

    it("gives the median days to fix over the last 90 days", async () => {
      expect((await loadPulse(history().client, ME, now)).timeToFix).toMatchObject({ days: 90, cases: 2, medianDays: 8 });
    });

    it("counts the register by kind, retired assets left out, and only while it's switched on", async () => {
      const db = history();
      const asset = (id: string, kind: string, status: string, owner = ME) => ({ id, owner, kind, status });
      db.tables.assets = [asset("1", "web_host", "active"), asset("2", "web_host", "unknown"), asset("3", "web_host", "retired"), asset("4", "kit_item", "active"), asset("5", "device", "active"), asset("9", "web_host", "active", "other")];
      expect((await loadPulse(db.client, ME, now)).assets).toBeNull();
      vi.stubEnv("ASSET_REGISTER_ENABLED", "true");
      const { assets } = await loadPulse(db.client, ME, now);
      expect(assets).toEqual({
        known: 4,
        byKind: [{ kind: "web_host", known: 2, seenRecently: 1 }, { kind: "device", known: 1, seenRecently: 1 }, { kind: "kit_item", known: 1, seenRecently: null }],
      });
      expect(assets!.byKind.reduce((n, k) => n + k.known, 0)).toBe(assets!.known);
    });

    it("names each part it couldn't read, and never shows a zero for it", async () => {
      vi.stubEnv("ASSET_REGISTER_ENABLED", "true");
      const db = history();
      db.failures.finding_lifecycle = { message: "down" };
      db.failures.assets = { message: "down" };
      const pulse = await loadPulse(db.client, ME, now);
      expect(pulse).toMatchObject({ change: null, timeToFix: null, assets: null });
      expect(pulse.couldNotCheck).toEqual(expect.arrayContaining(["change", "timeToFix", "assets"]));
    });
  });

  it("leaves out what only the owner may see when a team member reads it", async () => {
    const db = seed();
    db.tables.uptime_monitors.push({ id: "u1", owner: ME, last_status: "down", last_checked_at: daysFrom(0) });
    db.tables.engagements.push({ id: "g2", owner: ME, state: "in_window" });
    db.tables.assets = [{ id: "d1", owner: ME, kind: "device", status: "active" }, { id: "w1", owner: ME, kind: "web_host", status: "active" }];
    vi.stubEnv("ASSET_REGISTER_ENABLED", "true");
    const pulse = await loadPulse(db.client, ME, now, { shared: true });
    expect(pulse).toMatchObject({ shared: true, uptime: null, tests: null, assets: { known: 1 }, sites: { monitored: 2 }, couldNotCheck: [] });
    const own = await loadPulse(db.client, ME, now);
    expect(own).toMatchObject({ uptime: { down: 1 }, tests: { active: 1 }, assets: { known: 2 } });
    expect(own).not.toHaveProperty("shared");
  });

  it("counts outages and tests under way once the account has them", async () => {
    const db = seed();
    db.tables.uptime_monitors.push({ id: "u1", owner: ME, last_status: "down", last_checked_at: daysFrom(0) }, { id: "u2", owner: ME, last_status: "seems_down", last_checked_at: daysFrom(0) });
    db.tables.engagements.push({ id: "g2", owner: ME, state: "in_window" });
    expect(await loadPulse(db.client, ME, now)).toMatchObject({ uptime: { down: 1, monitored: 2, notKnown: 1 }, tests: { active: 1 } });
  });
});
