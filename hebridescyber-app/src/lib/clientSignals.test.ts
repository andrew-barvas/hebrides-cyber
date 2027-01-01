import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { loadClientSignals } from "./clientSignals";
import { buildTriageIndex } from "./findingTriage";
import type { PortfolioInput } from "./portfolioReport";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const NOW = new Date("2026-12-31T12:00:00.000Z");
const day = (n: number) => new Date(NOW.getTime() + n * 86_400_000).toISOString();
const ME = "o1";
const clientOf = new Map([["bakery.test", "bakery"], ["shop.bakery.test", "bakery"], ["garage.test", "garage"]]);
const scan = (id: string, at = day(-1)) => ({ id, completedAt: at, score: 80, findings: [] });
const input = (over: Partial<PortfolioInput> = {}): PortfolioInput => ({
  sites: [
    { targetUrl: "https://bakery.test/", scan: scan("s1") },
    { targetUrl: "https://Shop.bakery.test/", scan: scan("s2") },
    { targetUrl: "https://garage.test/", scan: scan("s3") },
    { targetUrl: "https://nobody.test/", scan: scan("s4") },
  ],
  triage: buildTriageIndex([], NOW),
  now: NOW,
  ...over,
});
const tls = (scan_id: string, expires: string) => ({ scan_id, results: { tls: { status: "checked", certificateExpiresAt: expires } } });
const open = (id: string, host: string, firstSeen: number, over: object = {}) => ({ id, owner: ME, target_host: host, check_id: id, severity: "critical", title: id, first_seen_at: day(firstSeen), resolved_at: null, ...over });
const exposure = (id: string, asset_id: string, over: object = {}) => ({ id, owner: ME, asset_id, verdict: "exposed", status: "open", ...over });
const asset = (id: string, kind: string, asset_key: string, owner = ME) => ({ id, owner, kind, asset_key });

let db: MemoryDb;
beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  vi.spyOn(console, "error").mockImplementation(() => {});
  db = memoryDb({
    users: [{ id: ME, email: "o1@example.test", is_admin: false }],
    subscriptions: [{ id: "sub", owner: ME, plan: "agency", status: "active" }],
    scan_results: [tls("s1", day(-2)), tls("s2", day(10)), tls("s3", day(200)), tls("s4", day(-5))],
    uptime_monitors: [
      { id: "u1", owner: ME, target_url: "https://bakery.test", last_status: "down", last_checked_at: day(0) },
      { id: "u2", owner: ME, target_url: "https://garage.test", last_status: "down", last_checked_at: day(-3) },
      { id: "u3", owner: "o2", target_url: "https://garage.test", last_status: "down", last_checked_at: day(0) },
    ],
    threat_assets: [asset("a1", "web_host", "bakery.test"), asset("a2", "service", "garage.test:22/tcp"), asset("a3", "device", "garage.test"), asset("a4", "web_host", "nobody.test")],
    threat_exposures: [exposure("e1", "a1"), exposure("e2", "a2"), exposure("e3", "a3"), exposure("e4", "a4"), exposure("e5", "a2", { verdict: "possibly_exposed" })],
    sla_policies: [{ owner: ME, critical_days: 7, high_days: 30, medium_days: 90, low_days: 180, warn_days: 3, alerts_enabled: true }],
    finding_lifecycle: [open("late", "bakery.test", -8), open("in-time", "bakery.test", -2), open("theirs", "garage.test", -90, { owner: "o2" }), open("spare", "nobody.test", -90)],
  });
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("loadClientSignals", () => {
  it("gives each client what is urgent on its own sites, and nobody else's", async () => {
    const { byClient, couldNotCheck } = await loadClientSignals(db.client, ME, input(), clientOf, { shared: false });
    expect(Object.fromEntries(byClient)).toEqual({
      bakery: { threats: 1, certsExpired: 1, sitesDown: 1, overdue: 1, certsExpiring: 1 },
      garage: { threats: 1, certsExpired: 0, sitesDown: 0, overdue: 0, certsExpiring: 0 },
    });
    expect(couldNotCheck).toEqual([]);
  });

  it("leaves out a certificate read too long ago, and a finding somebody accepted", async () => {
    const accepted = buildTriageIndex([{ target_host: "bakery.test", check_id: "late", state: "accepted_risk", reason: "r", expires_at: null } as never], NOW);
    const sites = input().sites.map((s) => ({ ...s, scan: scan(s.scan!.id, day(-20)) }));
    const { byClient } = await loadClientSignals(db.client, ME, input({ sites, triage: accepted }), clientOf, { shared: false });
    expect(byClient.get("bakery")).toMatchObject({ certsExpired: 0, certsExpiring: 0, overdue: 0 });
  });

  it("keeps outages to the account's owner, and threats to accounts that have Threat Watch", async () => {
    const team = await loadClientSignals(db.client, ME, input(), clientOf, { shared: true });
    expect(team.byClient.get("bakery")).toMatchObject({ sitesDown: null, threats: 1 });
    vi.stubEnv("THREAT_WATCH_ENABLED", "false");
    const off = await loadClientSignals(db.client, ME, input(), clientOf, { shared: false });
    expect(off.byClient.get("bakery")).toMatchObject({ threats: null, sitesDown: 1 });
    expect([...team.couldNotCheck, ...off.couldNotCheck]).toEqual([]);
  });

  it.each([
    ["threat_exposures", "threats", "tracked threats"],
    ["scan_results", "certsExpired", "certificates"],
    ["uptime_monitors", "sitesDown", "uptime"],
    ["finding_lifecycle", "overdue", "fix deadlines"],
    ["sla_policies", "overdue", "fix deadlines"],
  ])("names what it couldn't read from %s, never as zero, and still gives the rest", async (table, key, words) => {
    db.fail({ table, op: "select", message: "down" });
    const { byClient, couldNotCheck } = await loadClientSignals(db.client, ME, input(), clientOf, { shared: false });
    expect(couldNotCheck).toEqual([words]);
    expect(byClient.get("bakery")![key as "threats"]).toBeNull();
    expect(Object.values(byClient.get("bakery")!).filter((n) => n === 1).length).toBeGreaterThanOrEqual(3);
  });
});
