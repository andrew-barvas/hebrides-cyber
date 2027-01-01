// A likelihood jump or changed fix advice, from the feed job to the message,
// against the in-memory database with the senders stubbed.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { NO_FACTS } from "./advisoryFacts";
import { storeAdvisoryFacts } from "./advisoryFactsStore";
import type { AdvisoryCandidate } from "./advisoryFeeds";
import { MAX_SEND_ATTEMPTS, RETRY_AFTER_HOURS } from "./alerts";
import { runChangeAlerts } from "./changeAlerts";
import { epssJumped, refreshIntel } from "./job";
import { memoryDb, type MemoryDb } from "./testDb";

const CVE = "CVE-2026-0001";
const NOW = new Date("2026-12-24T12:00:00.000Z");
type Row = Record<string, unknown>;
const exposure = (over: Row = {}): Row => ({ id: "x1", owner: "o1", threat_id: "t1", asset_id: "a1", verdict: "exposed", status: "open", first_seen_at: "2026-12-20T00:00:00.000Z", ...over });

function seed(over: Record<string, Row[]> = {}): MemoryDb {
  const db = memoryDb({
    subscriptions: [{ owner: "o1", plan: "pro", status: "active", slack_webhook_url: "https://hooks.slack.com/services/T/B/x", ms_teams_webhook_url: null }],
    users: [{ id: "o1", email: "owner@example.test", is_admin: false }],
    threats: [{ id: "t1", slug: "nemesiis", name: "NemesIIS", severity: "high", status: "published" }],
    threat_cves: [{ id: "c1", threat_id: "t1", cve_id: CVE, kev_date_added: null, public_exploit_seen_at: null, epss_alert_base: 0.1, threats: { status: "published" }, "threats.status": "published" }],
    threat_exposures: [exposure()],
    ...over,
  });
  db.setNow(NOW.toISOString());
  return db;
}
const sb = (db: MemoryDb) => db.client as unknown as SupabaseClient;
const deps = () => ({ sendEmail: vi.fn(async (_input: { to: string | string[]; subject: string; html: string }) => ({ ok: true })), sendSlack: vi.fn(async (_u: string, _t: string, _l: string[], _k: string) => {}), sendTeams: vi.fn(async () => {}) });

async function feed(db: MemoryDb, epss: number): Promise<string[]> {
  const summary = { errors: [] as string[], intelWarnings: [] as string[], intelRefreshed: 0 };
  const sources = { kev: null, loadEpss: async () => new Map([[CVE, { epss, percentile: 0.9 }]]), loadExploitDb: async () => null, loadPocIndex: async () => null };
  await refreshIntel(sb(db), sources, NOW, summary as never, false);
  return summary.errors;
}
const change = (over: Row = {}): Row => ({ id: "ch1", threat_id: "t1", cve_id: CVE, kind: "likelihood", from_score: 0.1, to_score: 0.4, source: null, change_key: "0.4", created_at: NOW.toISOString(), ...over });

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
});
afterEach(() => {
  vi.unstubAllEnvs();
});

it("counts a rise of 0.2, or across a half, as a jump", () => {
  expect([epssJumped(0.1, 0.3), epssJumped(0.1, 0.29), epssJumped(0.45, 0.5), epssJumped(0.5, 0.6), epssJumped(0.9, 0.1)]).toEqual([true, false, true, false, false]);
});

describe("a feed with one jump", () => {
  it("sends one alert, and none on the next run", async () => {
    const db = seed();
    expect(await feed(db, 0.42)).toEqual([]);
    const d = deps();
    expect(await runChangeAlerts(sb(db), { now: NOW, deps: d })).toMatchObject({ messagesSent: 2, accountsTold: 1, errors: [] });
    const mail = d.sendEmail.mock.calls[0][0];
    expect(mail.subject).toBe("Attacks now more likely: NemesIIS");
    expect(mail.html).toContain("42%, up from 10%");
    expect(mail.html).toMatch(/It isn('|&#39;)t your own chance of being attacked/);
    await feed(db, 0.42);
    expect(await runChangeAlerts(sb(db), { now: NOW, deps: d })).toMatchObject({ messagesSent: 0, errors: [] });
    expect(d.sendEmail).toHaveBeenCalledTimes(1);
    expect(db.rows("threat_changes")).toHaveLength(1);
  });

  it("starts from the first score it sees, follows a draft quietly, and isn't reset by a fall", async () => {
    const fresh = seed();
    fresh.rows("threat_cves")[0].epss_alert_base = null;
    await feed(fresh, 0.9);
    expect(fresh.rows("threat_cves")[0].epss_alert_base).toBe(0.9);
    await feed(fresh, 0.2);
    await feed(fresh, 0.9);
    expect(fresh.rows("threat_changes")).toEqual([]);
  });

  it("tries again when the change couldn't be recorded", async () => {
    const db = seed();
    db.fail({ table: "threat_changes", op: "upsert", message: "down", once: true });
    expect(await feed(db, 0.42)).toEqual([`changes to ${CVE}: down`]);
    expect(db.rows("threat_cves")[0].epss_alert_base).toBe(0.1);
    await feed(db, 0.42);
    expect(db.rows("threat_changes")).toHaveLength(1);
  });
});

// The stages leading up to "being used in attacks": exploit code goes public, CISA lists it, ransomware groups use it.
describe("a threat that reaches a new stage", () => {
  const REFRESHED = "2026-12-23T12:00:00.000Z";
  const listed = (ransomware = false) => new Map([[CVE, { dateAdded: "2026-12-24", ransomware }]]);
  const stages = async (db: MemoryDb, over: Record<string, unknown>) => {
    const summary = { errors: [] as string[], intelWarnings: [] as string[], intelRefreshed: 0 };
    const sources = { kev: null, loadEpss: async () => null, loadExploitDb: async () => null, loadPocIndex: async () => null, ...over };
    await refreshIntel(sb(db), sources as never, NOW, summary as never, false);
    return summary.errors;
  };
  const known = (over: Row = {}) => {
    const db = seed();
    Object.assign(db.rows("threat_cves")[0], { intel_refreshed_at: REFRESHED, kev_ransomware: null, ...over });
    return db;
  };
  const kinds = (db: MemoryDb) => db.rows("threat_changes").map((c) => c.kind);

  it("tells the account once when exploit code goes public, without a link to it", async () => {
    const db = known();
    const sources = { loadPocIndex: async () => new Set([CVE]) };
    expect(await stages(db, sources)).toEqual([]);
    const d = deps();
    await runChangeAlerts(sb(db), { now: NOW, deps: d });
    const mail = d.sendEmail.mock.calls[0][0];
    expect(mail.subject).toBe("Exploit code now public: NemesIIS");
    expect(mail.html).toContain(`Code that exploits ${CVE} is now public`);
    expect(mail.html).not.toMatch(/github|exploit-db/i);
    await stages(db, sources);
    await runChangeAlerts(sb(db), { now: NOW, deps: d });
    expect(d.sendEmail).toHaveBeenCalledTimes(1);
  });

  it("says when CISA lists it, and that ransomware groups use it, in one message", async () => {
    const db = known();
    await stages(db, { kev: listed(true) });
    const d = deps();
    expect(await runChangeAlerts(sb(db), { now: NOW, deps: d })).toMatchObject({ accountsTold: 1, errors: [] });
    const mail = d.sendEmail.mock.calls[0][0];
    expect(mail.subject).toBe("Now used in attacks: NemesIIS");
    expect(mail.html).toContain(`CISA now lists ${CVE} as used in real attacks`);
    expect(mail.html).toContain(`CISA says ${CVE} is known to be used in ransomware attacks`);
  });

  it("says when ransomware groups start using one CISA already listed", async () => {
    const db = known({ kev_date_added: "2026-12-10", kev_ransomware: false });
    await stages(db, { kev: new Map([[CVE, { dateAdded: "2026-12-10", ransomware: true }]]) });
    expect(kinds(db)).toEqual(["ransomware"]);
    const d = deps();
    await runChangeAlerts(sb(db), { now: NOW, deps: d });
    expect(d.sendEmail.mock.calls[0][0].subject).toBe("Now used in ransomware attacks: NemesIIS");
  });

  it("isn't news on the first look at a flaw, on a draft, or when a feed couldn't be read", async () => {
    const first = known({ intel_refreshed_at: null });
    await stages(first, { kev: listed(true), loadPocIndex: async () => new Set([CVE]) });
    const draft = known({ threats: { status: "draft" } });
    await stages(draft, { kev: listed(true), loadPocIndex: async () => new Set([CVE]) });
    const unread = known({ kev_date_added: "2026-12-10", kev_ransomware: true, public_exploit_seen_at: REFRESHED });
    await stages(unread, {});
    await stages(unread, { kev: new Map([[CVE, { dateAdded: "2026-12-10", ransomware: true }]]) });
    expect([kinds(first), kinds(draft), kinds(unread)]).toEqual([[], [], []]);
    // The facts themselves are still kept.
    expect(first.rows("threat_cves")[0]).toMatchObject({ kev_date_added: "2026-12-24" });
  });

  it("isn't news when it was true before we last looked", async () => {
    const both = { kev: new Map([[CVE, { dateAdded: "2023-05-01", ransomware: true }]]), loadExploitDb: async () => new Set([CVE]), loadPocIndex: async () => new Set([CVE]) };
    // CISA's list couldn't be read the first time. An old listing isn't new because we saw it late.
    const late = known({ public_exploit_seen_at: REFRESHED });
    await stages(late, both);
    // Retired for months, then published again: nobody was looking meanwhile.
    const back = known({ intel_refreshed_at: "2026-09-01T00:00:00.000Z" });
    await stages(back, { ...both, kev: listed(true) });
    expect([kinds(late), kinds(back)]).toEqual([[], []]);
    expect(late.rows("threat_cves")[0]).toMatchObject({ kev_date_added: "2023-05-01" });
  });

  it("doesn't count as a first look until CISA's list and both exploit indexes were read", async () => {
    const db = known({ intel_refreshed_at: null });
    const epss = { loadEpss: async () => new Map([[CVE, { epss: 0.1, percentile: 0.5 }]]) };
    await stages(db, { ...epss, kev: new Map(), loadExploitDb: async () => new Set() });
    expect(db.rows("threat_cves")[0]).toMatchObject({ epss: 0.1, intel_refreshed_at: null });
    await stages(db, { ...epss, kev: new Map(), loadExploitDb: async () => new Set(), loadPocIndex: async () => new Set([CVE]) });
    expect(kinds(db)).toEqual([]);
    expect(db.rows("threat_cves")[0].intel_refreshed_at).toBe(NOW.toISOString());
  });

  it("still saves CISA's date, which sets the deadline, while the database can't hold the new kinds", async () => {
    const db = known();
    db.fail({ table: "threat_changes", op: "upsert", message: "violates check constraint", code: "23514", once: true });
    expect(await stages(db, { kev: listed() })).toEqual([]);
    expect(db.rows("threat_cves")[0].kev_date_added).toBe("2026-12-24");
  });

  it("keeps the old facts when the change couldn't be recorded, so the next run sees it", async () => {
    const db = known();
    db.fail({ table: "threat_changes", op: "upsert", message: "down", once: true });
    expect(await stages(db, { kev: listed() })).toHaveLength(1);
    expect(db.rows("threat_cves")[0].kev_date_added).toBeNull();
    await stages(db, { kev: listed() });
    expect(kinds(db)).toEqual(["exploited"]);
  });
});

describe("changed fix advice", () => {
  const candidate = (kb: string, revisedAt = "2026-12-24T00:00:00.000Z"): AdvisoryCandidate => ({
    feed: "msrc", key: CVE, cveId: CVE, title: "t", product: "IIS", score: 9, exploited: false, signal: "critical", severity: "critical", disclosedAt: "2026-12-01",
    source: { url: "https://msrc.microsoft.com/x", title: "a" }, facts: { ...NO_FACTS, revisedAt, fixes: kb ? [{ kb, build: "1", restart: "yes", products: ["IIS"] }] : [] },
  });

  it("is recorded once, and never for a first sighting, an older advisory or an empty one", async () => {
    const db = seed();
    for (const c of [candidate("111"), candidate("111"), candidate("999", "2026-01-01T00:00:00.000Z")]) await storeAdvisoryFacts(sb(db), [c], NOW);
    expect(db.rows("threat_changes")).toEqual([]);
    // The older advisory's text is what's stored now, so go back to the newer one's first.
    db.rows("threat_advisory_facts").splice(0);
    await storeAdvisoryFacts(sb(db), [candidate("111")], NOW);
    await storeAdvisoryFacts(sb(db), [candidate("")], NOW);
    expect(db.rows("threat_changes")).toEqual([]);
    db.rows("threat_advisory_facts").splice(0);
    await storeAdvisoryFacts(sb(db), [candidate("111")], NOW);
    for (let i = 0; i < 2; i++) expect(await storeAdvisoryFacts(sb(db), [candidate("222")], NOW)).toMatchObject({ error: null });
    expect(db.rows("threat_changes")).toMatchObject([{ kind: "fix_advice", source: "msrc", cve_id: CVE }]);
    const d = deps();
    await runChangeAlerts(sb(db), { now: NOW, deps: d });
    expect(d.sendSlack.mock.calls[0].slice(1, 3)).toEqual(["Fix advice changed: NemesIIS", [expect.stringContaining(`Microsoft changed its fix advice for ${CVE}`)]]);
  });

  it("isn't the same updates in another order, or the same moment written another way", async () => {
    const db = seed();
    const first = candidate("111");
    first.facts.fixes[0].products = ["A", "B"];
    await storeAdvisoryFacts(sb(db), [first], NOW);
    db.rows("threat_advisory_facts")[0].revised_at = "2026-12-24T01:00:00+01:00"; // midnight UTC, as first said
    const again = candidate("111");
    again.facts.fixes[0].products = ["B", "A"];
    await storeAdvisoryFacts(sb(db), [again], NOW);
    expect(db.rows("threat_changes")).toEqual([]);
    await storeAdvisoryFacts(sb(db), [candidate("222")], NOW);
    expect(db.rows("threat_changes")).toHaveLength(1);
  });

  it("keeps the old text when the change couldn't be noted, so the next run sees it", async () => {
    const db = seed();
    await storeAdvisoryFacts(sb(db), [candidate("111")], NOW);
    db.fail({ table: "threat_changes", op: "upsert", message: "down", once: true });
    expect((await storeAdvisoryFacts(sb(db), [candidate("222")], NOW)).error).toMatch(/could not record changed fix advice/);
    expect(JSON.stringify(db.rows("threat_advisory_facts"))).toContain("111");
  });
});

describe("who hears about a change", () => {
  it.each([
    ["fixed", { status: "verified_fixed" }],
    ["not seen", { verdict: "not_seen", status: null }],
    ["first seen after the change", { first_seen_at: "2026-12-24T13:00:00.000Z" }],
    ["another threat", { threat_id: "t2" }],
  ])("nobody whose asset is %s", async (_why, over) => {
    const d = deps();
    await runChangeAlerts(sb(seed({ threat_exposures: [exposure(over)], threat_changes: [change()] })), { now: NOW, deps: d });
    expect(d.sendEmail).not.toHaveBeenCalled();
  });

  it("nobody who switched it off, even if they switch it back on", async () => {
    const db = seed({ threat_changes: [change()], threat_alert_routes: [{ owner: "o1", channels: {}, extra_recipients: [], escalate_first_hours: 24, escalate_second_hours: 168, change_alerts: false }] });
    const d = deps();
    await runChangeAlerts(sb(db), { now: NOW, deps: d });
    db.rows("threat_alert_routes")[0].change_alerts = true;
    await runChangeAlerts(sb(db), { now: NOW, deps: d });
    expect(d.sendEmail).not.toHaveBeenCalled();
  });

  it("nobody twice, when more than a thousand accounts have been told about it", async () => {
    const told = (owner: string) => ({ change_id: "ch1", owner, channels_sent: ["email"], attempts: 1, notified_at: NOW.toISOString(), gave_up_at: null, created_at: NOW.toISOString() });
    const db = seed({ threat_changes: [change()], threat_change_alerts: [...Array.from({ length: 1000 }, (_, i) => told(`a${String(i).padStart(4, "0")}`)), told("o1")] });
    db.maxRows = 1000;
    const d = deps();
    await runChangeAlerts(sb(db), { now: NOW, deps: d });
    expect(d.sendEmail).not.toHaveBeenCalled();
  });

  it("puts every change to one threat in one message", async () => {
    const d = deps();
    await runChangeAlerts(sb(seed({ threat_changes: [change(), change({ id: "ch2", kind: "fix_advice", source: "oracle", change_key: "k" })] })), { now: NOW, deps: d });
    expect(d.sendEmail).toHaveBeenCalledTimes(1);
    expect(d.sendEmail.mock.calls[0][0].subject).toBe("New details: NemesIIS");
    expect(d.sendEmail.mock.calls[0][0].html).toContain("/dashboard/threats/nemesiis?account=o1");
  });
});

describe("failures", () => {
  it("retries only the channel that failed, then gives up", async () => {
    const db = seed({ threat_changes: [change()] });
    const d = { ...deps(), sendSlack: vi.fn(async () => { throw new Error("slack down"); }) };
    const at = (hours: number) => new Date(NOW.getTime() + hours * 3_600_000);
    const last = RETRY_AFTER_HOURS[MAX_SEND_ATTEMPTS - 1];
    for (let i = 0; i <= last + 1; i++) await runChangeAlerts(sb(db), { now: at(i), deps: d });
    expect([d.sendEmail.mock.calls.length, d.sendSlack.mock.calls.length]).toEqual([1, MAX_SEND_ATTEMPTS]);
    expect(db.rows("threat_change_alerts")[0]).toMatchObject({ channels_sent: ["email"], notified_at: null, gave_up_at: at(last).toISOString() });
  });

  it("sends nothing while off, unreadable, not migrated or already running", async () => {
    const d = deps();
    const run = (db: MemoryDb) => runChangeAlerts(sb(db), { now: NOW, deps: d });
    const down = seed();
    down.fail({ table: "threat_changes", op: "select", message: "down" });
    expect((await run(down)).errors).toHaveLength(1);
    const old = seed();
    old.fail({ table: "threat_changes", op: "select", message: "no table", code: "42P01" });
    expect(await run(old)).toMatchObject({ skipped: "migration 123 is not applied", errors: [] });
    const busy = seed({ threat_changes: [change()], threat_watch_runs: [{ job: "threat-watch-alerts", last_started_at: NOW.toISOString() }] });
    for (const r of busy.rows("threat_watch_runs")) r.job = (await import("./alerts")).ALERT_JOB;
    expect((await run(busy)).skipped).toMatch(/in progress/);
    const broken = seed({ threat_changes: [change()] });
    broken.fail({ table: "threat_exposures", op: "select", message: "down" });
    expect((await run(broken)).errors).toEqual(["Could not read exposures: down"]);
    expect((await run(seed({ threat_changes: [change()], tool_kill_switches: [{ tool_name: "threat_watch.alerts", disabled: true }] }))).skipped).toMatch(/switch is off/);
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    expect((await run(seed({ threat_changes: [change()] }))).skipped).toMatch(/not true/);
    expect(d.sendEmail).not.toHaveBeenCalled();
  });
});
