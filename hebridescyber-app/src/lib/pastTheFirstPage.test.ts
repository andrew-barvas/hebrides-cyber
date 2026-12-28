// Supabase returns at most 1,000 rows and says nothing. A job that reads "the
// oldest 1,000" also stops for good once that many rows it can't act on pile up.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runDeviceMatchJob } from "./deviceAgent/matchJob";
import type { MatchDeps } from "./deviceAgent/matching";
import { windowsInventory } from "./deviceAgent/testFixtures";
import { loadCampaignResults } from "./phishing/campaignStore";
import { applyPhishingRetention } from "./phishing/retention";
import { runThreatAlerts, type AlertDeps } from "./threatWatch/alerts";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const NOW = new Date("2026-12-15T12:00:00.000Z");
const ago = (hours: number) => new Date(NOW.getTime() - hours * 3_600_000).toISOString();
const pad = (i: number) => String(i).padStart(5, "0");
const many = <T,>(n: number, make: (i: number) => T) => Array.from({ length: n }, (_, i) => make(i));
/** The same cap as production. */
const capped = (seed: Parameters<typeof memoryDb>[0]): MemoryDb => {
  const db = memoryDb(seed);
  db.maxRows = 1000;
  return db;
};

describe("practice phishing", () => {
  const campaign = { id: "c1", owner: "o1", name: "All staff", status: "done", window_start: ago(24 * 9), window_end: ago(24 * 2), summary: null } as unknown as Parameters<typeof loadCampaignResults>[1];
  const people = (campaignId: string, n: number) => many(n, (i) => ({ id: `r${pad(i)}`, campaign_id: campaignId, owner: "o1", email: `p${i}@acme.example`, first_name: null, last_name: null, department: null, delivery_status: "sent", sent_at: ago(100) }));
  const clicks = (campaignId: string, n: number) => many(n, (i) => ({ id: `e${pad(i)}`, campaign_id: campaignId, owner: "o1", recipient_id: `r${pad(i)}`, type: "clicked" }));

  it("counts everyone in a campaign of 1,500", async () => {
    const db = capped({ phishing_campaigns: [], phishing_recipients: people("c1", 1500), phishing_events: clicks("c1", 1500) });
    const r = await loadCampaignResults(db.client, campaign, { includePeople: true });
    expect(r.people).toHaveLength(1500);
    expect(r.summary).toMatchObject({ delivered: 1500, clickRate: 100 });
  });

  it("clears an old campaign however many were cleared before it, and keeps a summary of everyone", async () => {
    const old = many(250, (i) => ({ id: `a${pad(i)}`, summary: { delivered: 1 }, window_end: ago(24 * 500) }));
    const db = capped({
      phishing_campaigns: [...old, { id: "z-last", summary: null, window_end: ago(24 * 400) }],
      phishing_recipients: people("z-last", 1200),
      phishing_events: clicks("z-last", 1200),
    });
    const r = await applyPhishingRetention(db.client, NOW);
    expect(r).toMatchObject({ ok: true, campaignsCleared: 1, summarised: 1 });
    expect(db.rows("phishing_recipients")).toEqual([]);
    expect(db.rows("phishing_campaigns").find((c) => c.id === "z-last")?.summary).toMatchObject({ delivered: 1200, clickRate: 100 });
  });
});

describe("Threat Watch alerts", () => {
  beforeEach(() => {
    process.env.THREAT_WATCH_ENABLED = "true";
  });
  afterEach(() => {
    delete process.env.THREAT_WATCH_ENABLED;
  });

  const ledger = (id: string, owner: string, over: Record<string, unknown> = {}) => ({
    id, owner, threat_id: "t1", asset_id: `asset-${id}`, exposure_id: "e1", verdict_rank: 2, route: "exposed", channels_sent: [], attempts: 0, last_error: null,
    created_at: ago(2), notified_at: null, gave_up_at: null, escalated_first_at: null, escalated_second_at: null, ...over,
  });
  const world = (alerts: Array<Record<string, unknown>>) => {
    const db = capped({
      subscriptions: [{ owner: "o1", plan: "tier_a", status: "active", slack_webhook_url: null, ms_teams_webhook_url: null }],
      users: [{ id: "o1", email: "owner@example.test", is_admin: false }],
      threats: [{ id: "t1", slug: "nemesiis", name: "NemesIIS", severity: "high", status: "published" }],
      threat_cves: [{ threat_id: "t1", cve_id: "CVE-2026-0001", kev_date_added: "2026-12-01" }],
      threat_assets: [{ id: "a1", owner: "o1", kind: "web_host", label: "shop.example" }],
      threat_exposures: [{ id: "e1", owner: "o1", threat_id: "t1", asset_id: "a1", verdict: "exposed", confidence: "medium", reason: "version_in_range", evidence: { source: "web_tech", observed: { product: "IIS", version: "10.0" }, ruleId: "r1", catalogueVersion: 1, observedAt: ago(3) }, status: "open", check_error: null, assignee: null, first_alerted_at: null, first_seen_at: ago(90), last_checked_at: ago(3), last_changed_at: ago(3) }],
      threat_exposure_events: [],
      threat_alerts: alerts,
    });
    db.setNow(NOW.toISOString());
    return db;
  };
  const deps = () => ({ sendEmail: vi.fn(async () => ({ ok: true })), sendSlack: vi.fn(), sendTeams: vi.fn(), forwardSiem: vi.fn(), triggerOncall: vi.fn(async () => ({ sent: 0, errors: [] as string[] })) });

  it("tells a customer although 1,000 older alerts belong to accounts that have left", async () => {
    const db = world([...many(1000, (i) => ledger(`a${pad(i)}`, "gone", { created_at: ago(200) })), ledger("z1", "o1")]);
    const d = deps();
    const s = await runThreatAlerts(db.client, { now: NOW, deps: d as unknown as AlertDeps });
    expect(s.errors).toEqual([]);
    expect(d.sendEmail).toHaveBeenCalledTimes(1);
  });

  it("escalates although 1,000 older urgent alerts were dealt with", async () => {
    const urgent = { route: "urgent", notified_at: ago(400) };
    const db = world([...many(1000, (i) => ledger(`a${pad(i)}`, "gone", urgent)), ledger("z1", "o1", { ...urgent, notified_at: ago(300) })]);
    const d = deps();
    const s = await runThreatAlerts(db.client, { now: NOW, deps: d as unknown as AlertDeps });
    expect(s.errors).toEqual([]);
    expect(d.sendEmail).toHaveBeenCalledTimes(1);
  });
});

describe("matching device reports", () => {
  const deps = async (): Promise<MatchDeps> => ({ cveIndex: null, queryOsvBatch: async () => ({ ok: true, vulnIds: [] }), fetchOsvVulnDetails: async () => ({ details: new Map(), failed: [] }), fetchEolProduct: async () => [], now: NOW });
  const device = (id: string, seen: string, matched: string | null) => ({ id, owner: "o1", last_seen_at: seen, matched_at: matched, pending_first_seen: {}, revoked_at: null });
  const inventory = (id: string, body: unknown) => ({ id: `i-${id}`, device_id: id, received_at: ago(1), inventory: body });

  it("reaches a new report past 1,000 devices that were matched long ago", async () => {
    const db = capped({ agent_devices: [...many(1000, (i) => device(`a${pad(i)}`, ago(900), ago(899))), device("z1", ago(1), null)], agent_inventories: [inventory("z1", windowsInventory())] });
    expect(await runDeviceMatchJob(db.client, deps)).toMatchObject({ matched: 1 });
  });

  it("isn't blocked by a batch of reports it can't read", async () => {
    const bad = many(5, (i) => `a${i}`);
    const db = capped({ agent_devices: [...bad.map((id) => device(id, ago(50), null)), device("z1", ago(1), null)], agent_inventories: [...bad.map((id) => inventory(id, { broken: true })), inventory("z1", windowsInventory())] });
    expect(await runDeviceMatchJob(db.client, deps, { limit: 5 })).toMatchObject({ matched: 1, skipped: 5 });
  });
});
