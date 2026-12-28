import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { rule } from "../../../bench/threatWatch/fixtures";
const tickets = vi.hoisted(() => ({ closeVerifiedThreatTickets: vi.fn(async () => ({ closed: 0, failed: 0 })) }));
vi.mock("./threatTickets", async (importOriginal) => ({ ...(await importOriginal<typeof import("./threatTickets")>()), ...tickets }));
import { assetWrite, evaluateOwner, loadPublishedSnapshots, runThreatWatch } from "./runner";
import { IIS_PRESENCE_RULES } from "./starters";
import { memoryDb, type MemoryDb } from "./testDb";
import type { MatchRule } from "./catalogue";

const T0 = new Date("2026-12-14T06:00:00.000Z");
const at = (hours: number) => new Date(T0.getTime() + hours * 3_600_000);
const iso = (hours: number) => at(hours).toISOString();

const KB_RULE = rule({ id: "agent-exchange", source: "agent_software", product: "Exchange", vulnerable_if: { kb_missing_any: ["KB5042222"] }, fixed_if: { kb_present_any: ["KB5042222"] } });

const snapshot = (slug: string, rules: MatchRule[], version = 1) => ({
  schema: 1,
  version,
  publishedAt: iso(-48),
  changeNote: null,
  slug,
  name: slug,
  severity: "high",
  summary: "",
  affectedText: "",
  fixText: "",
  mitigationText: null,
  blogSlug: null,
  cves: [],
  rules,
  guidance: { fix: [], afterPatch: [] },
  sources: [],
});

const scanResults = (techs: Array<{ name: string; version: string | null }>, nmap: unknown = { status: "completed", ports: [{ port: 443, protocol: "tcp", state: "open", service: "https", product: "Microsoft IIS httpd", productVersion: "10.0" }] }) => ({
  fingerprint: { status: "checked", technologies: techs.map((t) => ({ ...t, category: "web-server", confidence: "high", source: "header" })), riskySoftware: [] },
  extended: { nmap },
});

const inventory = (hotfixes: string[]) => ({
  os: { family: "windows", name: "Windows Server 2022", version: "10.0", build: "20348" },
  software_checked: true,
  software: [{ name: "Microsoft Exchange Server", version: "15.2" }],
  hotfixes: hotfixes.map((id) => ({ id })),
});

function seed(): MemoryDb {
  const db = memoryDb({
    subscriptions: [
      { owner: "o1", plan: "pro", status: "active", slack_webhook_url: null, ms_teams_webhook_url: null },
      { owner: "o2", plan: "basic", status: "active", slack_webhook_url: null, ms_teams_webhook_url: null },
      { owner: "o3", plan: "pro", status: "cancelled", slack_webhook_url: null, ms_teams_webhook_url: null },
    ],
    users: [],
    threats: [
      { id: "t-iis", slug: "nemesiis", status: "published", current_version: 1 },
      { id: "t-kb", slug: "exchange-kb", status: "published", current_version: 1 },
      { id: "t-draft", slug: "draft", status: "draft", current_version: null },
    ],
    threat_versions: [
      { id: "v-iis", threat_id: "t-iis", version: 1, snapshot: snapshot("nemesiis", IIS_PRESENCE_RULES), published_at: iso(-48) },
      { id: "v-kb", threat_id: "t-kb", version: 1, snapshot: snapshot("exchange-kb", [KB_RULE]), published_at: iso(-48) },
    ],
    scans: [
      { id: "s1", owner: "o1", target_url: "https://www.example.test", status: "completed", created_at: iso(-24), completed_at: iso(-24) },
      { id: "s2", owner: "o2", target_url: "https://basic.example.test", status: "completed", created_at: iso(-24), completed_at: iso(-24) },
    ],
    scan_results: [
      { scan_id: "s1", results: scanResults([{ name: "IIS", version: null }]) },
      { scan_id: "s2", results: scanResults([{ name: "nginx", version: "1.24.0" }], { status: "completed", ports: [] }) },
    ],
    agent_devices: [{ id: "d1", owner: "o1", name: "FILESERVER", hostname: "fs01", last_seen_at: iso(-1), revoked_at: null }],
    agent_inventories: [{ device_id: "d1", received_at: iso(-1), inventory: inventory(["KB5000001"]) }],
    kit_items: [],
  });
  db.setNow(T0.toISOString());
  return db;
}

const exposure = (db: MemoryDb, threatId: string, kind: string) => {
  const asset = db.rows("threat_assets").find((a) => a.kind === kind);
  return db.rows("threat_exposures").find((e) => e.threat_id === threatId && e.asset_id === asset?.id);
};
const strip = (rows: Array<Record<string, unknown>>) =>
  rows.map((row) => {
    const r = { ...row };
    delete r.last_checked_at;
    return r;
  });

describe("a shorter deadline for the most important assets", () => {
  const owner = { ownerId: "o1", plan: "agency", status: "active", isAdmin: false, slackWebhookUrl: null, teamsWebhookUrl: null } as never;
  const policy = (days: number | null) => ({ owner: "o1", critical_days: 15, high_days: 30, medium_days: 90, low_days: 180, warn_days: 3, alerts_enabled: true, threat_important_days: days });
  const run = async (days: number | null, change: (db: MemoryDb) => void = () => {}) => {
    const db = seed();
    db.tables.sla_policies = [policy(days)];
    db.tables.monitored_targets = [{ id: "m1", owner: "o1", target_url: "https://www.example.test", criticality: "high", environment: "production" }];
    change(db);
    await evaluateOwner(db.client, owner, await loadPublishedSnapshots(db.client), T0);
    return { site: exposure(db, "t-iis", "web_host")?.due_at, service: exposure(db, "t-iis", "service")?.due_at, device: exposure(db, "t-kb", "device")?.due_at };
  };

  it("applies to an important website and its services, and leaves the rest on the usual deadline", async () => {
    expect(await run(3)).toEqual({ site: iso(72), service: iso(72), device: iso(720) });
  });

  it("changes nothing when it isn't set", async () => {
    expect(await run(null)).toEqual({ site: iso(720), service: iso(720), device: iso(720) });
  });

  it("stops, to be tried again, rather than set a deadline it can't work out", async () => {
    await expect(run(3, (db) => db.fail({ table: "monitored_targets", op: "select", message: "down" }))).rejects.toThrow(/how important/);
    await expect(run(3, (db) => db.fail({ table: "sla_policies", op: "select", message: "down" }))).rejects.toThrow(/deadlines/);
  });
});

describe("runThreatWatch", () => {
  beforeEach(() => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("does nothing while the feature flag is off", async () => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "");
    const db = seed();
    expect(await runThreatWatch(db.client, { now: T0 })).toMatchObject({ skipped: "THREAT_WATCH_ENABLED is not true" });
    expect(db.writes).toEqual({});
  });

  it("is a quiet no-op before migration 093", async () => {
    const db = seed();
    db.fail({ table: "threat_watch_runs", op: "select", message: "relation does not exist", code: "42P01" });
    expect(await runThreatWatch(db.client, { now: T0 })).toMatchObject({ migrationPending: true, skipped: "migration 093 is not applied" });
  });

  it("first run: evaluates every paying account and records exposures, events, summaries and the watermark", async () => {
    const db = seed();
    const s = await runThreatWatch(db.client, { now: T0, worker: "w1" });
    expect(s.errors).toEqual([]);
    expect(s.threats).toBe(2);
    expect(s.owners.map((o) => o.ownerId).sort()).toEqual(["o1", "o2"]);

    // IIS with no version: Possibly exposed, Low, reason in words.
    expect(exposure(db, "t-iis", "web_host")).toMatchObject({ verdict: "possibly_exposed", confidence: "low", reason: "version_unknown", status: "open" });
    expect(exposure(db, "t-iis", "service")).toMatchObject({ verdict: "possibly_exposed", confidence: "medium", reason: "patch_level_unknown" });
    expect(exposure(db, "t-kb", "device")).toMatchObject({ verdict: "exposed", confidence: "high", reason: "kb_missing", status: "open" });
    // o2's site runs nginx: a quiet Not seen baseline, no status.
    const o2Web = db.rows("threat_exposures").find((e) => e.owner === "o2");
    expect(o2Web).toMatchObject({ verdict: "not_seen", status: null });

    expect(db.rows("threat_owner_summaries").find((r) => r.owner === "o1" && r.threat_id === "t-iis")).toMatchObject({ exposed: 0, possibly: 2, not_seen: 0, error: 0, catalogue_version: 1 });
    expect(db.rows("threat_owner_summaries").find((r) => r.owner === "o1" && r.threat_id === "t-kb")).toMatchObject({ exposed: 1, possibly: 0 });
    expect(db.rows("threat_exposure_events").map((e) => e.kind).sort()).toEqual(["first_assessed", "first_assessed", "first_assessed", "opened", "opened", "opened"]);
    expect(db.rows("threat_watch_runs").find((r) => r.job === "engine")).toMatchObject({ last_success_at: T0.toISOString(), last_error: null });
    expect(db.rows("threat_watch_runs").find((r) => r.job === "engine_full_sweep")).toMatchObject({ last_success_at: T0.toISOString() });
    expect(db.rows("threat_eval_jobs").every((j) => j.status === "done")).toBe(true);
  });

  it("queues every account that changed, not just the first read's worth", async () => {
    const db = seed();
    await runThreatWatch(db.client, { now: T0 });
    // o1's own scan sorts last, behind more of o2's than one read returns.
    db.tables.scans.push(...Array.from({ length: 5 }, (_, i) => ({ id: `a${i}`, owner: "o2", target_url: "https://basic.example.test", status: "completed", created_at: iso(1), completed_at: iso(1) })));
    db.tables.scans.push({ id: "z", owner: "o1", target_url: "https://www.example.test", status: "completed", created_at: iso(1), completed_at: iso(1) });
    db.tables.agent_devices = [];
    db.maxRows = 3;
    const before = db.rows("threat_eval_jobs").length;
    await runThreatWatch(db.client, { now: at(2) });
    expect(db.rows("threat_eval_jobs").slice(before).map((j) => j.owner).sort()).toEqual(["o1", "o2"]);
  });

  it("re-running the job changes nothing", async () => {
    const db = seed();
    await runThreatWatch(db.client, { now: T0 });
    const before = {
      assets: structuredClone(db.rows("threat_assets")),
      exposures: strip(structuredClone(db.rows("threat_exposures"))),
      events: db.rows("threat_exposure_events").length,
      summaries: structuredClone(db.rows("threat_owner_summaries")),
    };
    const writesBefore = { ...db.writes };
    db.setNow(iso(1));
    const s = await runThreatWatch(db.client, { now: at(1) });
    expect(s.errors).toEqual([]);
    expect(s.owners.map((o) => o.ownerId)).toEqual(["o1"]); // the agent reported within the window
    expect(s.owners[0]).toMatchObject({ inserted: 0, updated: 0, events: 0, summariesWritten: 0 });
    expect(db.rows("threat_assets")).toEqual(before.assets);
    expect(strip(db.rows("threat_exposures"))).toEqual(before.exposures);
    expect(db.rows("threat_exposure_events")).toHaveLength(before.events);
    expect(db.rows("threat_owner_summaries")).toEqual(before.summaries);
    expect(db.writes.threat_assets).toBe(writesBefore.threat_assets);
    expect(db.writes.threat_owner_summaries).toBe(writesBefore.threat_owner_summaries);
    // Only last_checked_at moved.
    expect(exposure(db, "t-kb", "device")!.last_checked_at).toBe(iso(1));
  });

  it("a failed source is Couldn't check and never closes a record", async () => {
    const db = seed();
    await runThreatWatch(db.client, { now: T0 });
    db.fail({ table: "scan_results", op: "select", message: "timeout" });
    db.setNow(iso(1));
    const s = await runThreatWatch(db.client, { now: at(1) });
    expect(s.errors).toEqual([]);
    expect(s.warnings).toContain("o1: we couldn't read this account's scan results");
    const web = exposure(db, "t-iis", "web_host")!;
    expect(web).toMatchObject({ verdict: "possibly_exposed", status: "open", check_error: { reason: "source_failed", note: "we couldn't read this account's scan results" } });
    expect(exposure(db, "t-iis", "service")).toMatchObject({ verdict: "possibly_exposed", status: "open" });
    expect(db.rows("threat_exposure_events").filter((e) => e.kind === "check_failed")).toHaveLength(2);
    expect(db.rows("threat_exposure_events").some((e) => e.kind === "closed" || e.kind === "verified")).toBe(false);
    expect(db.rows("threat_owner_summaries").find((r) => r.owner === "o1" && r.threat_id === "t-iis")).toMatchObject({ possibly: 2, check_failed: 2 });
  });

  it("a skipped run is caught up by the next", async () => {
    const db = seed();
    await runThreatWatch(db.client, { now: T0 });
    // A scan finishes at +3h with IIS gone; the +6h run never happens (GitHub skipped it).
    db.rows("scans").push({ id: "s3", owner: "o1", target_url: "https://www.example.test", status: "completed", created_at: iso(3), completed_at: iso(3) });
    db.rows("scan_results").push({ scan_id: "s3", results: scanResults([{ name: "nginx", version: "1.24.0" }], { status: "completed", ports: [{ port: 22, protocol: "tcp", state: "open", service: "ssh", product: "OpenSSH", productVersion: "9.9" }] }) });
    // The agent goes quiet, so only the scan can queue o1.
    db.rows("agent_devices")[0].last_seen_at = iso(-30);
    db.setNow(iso(12));
    const s = await runThreatWatch(db.client, { now: at(12) });
    expect(s.errors).toEqual([]);
    expect(s.owners.map((o) => o.ownerId)).toEqual(["o1"]);
    expect(exposure(db, "t-iis", "web_host")).toMatchObject({ verdict: "not_seen", status: "no_longer_seen" });
    // The port closed in a completed service scan: Not seen too.
    expect(exposure(db, "t-iis", "service")).toMatchObject({ verdict: "not_seen", status: "no_longer_seen" });
    expect(db.rows("threat_watch_runs").find((r) => r.job === "engine")!.last_success_at).toBe(iso(12));
  });

  it("leaves an exposure someone changed while it was evaluating, and looks again", async () => {
    const db = seed();
    await runThreatWatch(db.client, { now: T0 });
    db.rows("scans").push({ id: "s3", owner: "o1", target_url: "https://www.example.test", status: "completed", created_at: iso(3), completed_at: iso(3) });
    db.rows("scan_results").push({ scan_id: "s3", results: scanResults([{ name: "nginx", version: "1.24.0" }]) });
    // Someone starts work after the engine read the exposure and before it writes.
    const from = db.client.from.bind(db.client);
    let raced = false;
    vi.spyOn(db.client, "from").mockImplementation(((table: string) => {
      if (table === "scans" && !raced) {
        raced = true;
        Object.assign(exposure(db, "t-iis", "web_host")!, { status: "in_progress", last_changed_at: iso(4) });
      }
      return from(table);
    }) as never);
    const r = await evaluateOwner(db.client, { ownerId: "o1", plan: "pro", status: "active", isAdmin: false, slackWebhookUrl: null, teamsWebhookUrl: null } as never, await loadPublishedSnapshots(db.client), at(6));
    expect(raced).toBe(true);
    expect(r.conflicts).toBe(0);
    expect(exposure(db, "t-iis", "web_host")).toMatchObject({ status: "no_longer_seen" });
    const closed = db.rows("threat_exposure_events").filter((e) => e.kind === "closed" && e.exposure_id === exposure(db, "t-iis", "web_host")!.id);
    expect(closed).toMatchObject([{ from_value: "in_progress", to_value: "no_longer_seen" }]);
  });

  it("verifies a fix from the agent's update list", async () => {
    const db = seed();
    await runThreatWatch(db.client, { now: T0 });
    db.rows("agent_inventories")[0].inventory = inventory(["KB5000001", "KB5042222"]);
    db.rows("agent_devices")[0].last_seen_at = iso(1);
    db.setNow(iso(2));
    await runThreatWatch(db.client, { now: at(2) });
    expect(exposure(db, "t-kb", "device")).toMatchObject({ verdict: "not_seen", reason: "fixed_evidence", status: "verified_fixed", verified_at: iso(2) });
    expect(db.rows("threat_owner_summaries").find((r) => r.owner === "o1" && r.threat_id === "t-kb")).toMatchObject({ exposed: 0, fixed: 1 });
    // The confirmed fix closes its tickets (threatTickets.ts decides whether the account wants that).
    expect(tickets.closeVerifiedThreatTickets).toHaveBeenCalledWith(db.client, "o1", [exposure(db, "t-kb", "device")!.id]);
  });

  it("removes a revoked device's records", async () => {
    const db = seed();
    await runThreatWatch(db.client, { now: T0 });
    db.rows("agent_devices")[0].revoked_at = iso(1);
    db.rows("scans")[0].completed_at = iso(1); // something has to queue o1
    db.setNow(iso(2));
    const s = await runThreatWatch(db.client, { now: at(2) });
    expect(s.owners[0].removedAssets).toBe(1);
    expect(db.rows("threat_assets").some((a) => a.kind === "device")).toBe(false);
    expect(db.rows("threat_exposures").some((e) => e.threat_id === "t-kb")).toBe(false);
    expect(db.rows("threat_owner_summaries").find((r) => r.owner === "o1" && r.threat_id === "t-kb")).toMatchObject({ exposed: 0 });
  });

  it("a failed write fails the job, keeps the watermark, and a later run retries it", async () => {
    const db = seed();
    db.fail({ table: "threat_exposures", op: "insert", message: "disk full", once: true });
    const s = await runThreatWatch(db.client, { now: T0 });
    expect(s.jobsFailed).toBe(1);
    expect(s.errors.some((e) => e.includes("disk full"))).toBe(true);
    expect(db.rows("threat_watch_runs").find((r) => r.job === "engine")).toMatchObject({ last_success_at: null });
    expect(db.rows("threat_watch_runs").find((r) => r.job === "engine")!.last_error).toContain("disk full");
    const failed = db.rows("threat_eval_jobs").find((j) => j.last_error);
    expect(failed).toMatchObject({ status: "running", attempts: 1 });

    // 40 minutes later the job is claimable again and succeeds.
    db.setNow(new Date(T0.getTime() + 40 * 60_000).toISOString());
    const again = await runThreatWatch(db.client, { now: new Date(T0.getTime() + 40 * 60_000) });
    expect(again.errors).toEqual([]);
    expect(db.rows("threat_eval_jobs").every((j) => j.status === "done")).toBe(true);
    expect(exposure(db, "t-kb", "device")).toMatchObject({ verdict: "exposed" });
  });

  it("gives up on a job after three attempts", async () => {
    const db = seed();
    db.fail({ table: "threat_exposures", op: "insert", message: "disk full" });
    for (let i = 0; i < 3; i++) {
      const when = new Date(T0.getTime() + i * 40 * 60_000);
      db.setNow(when.toISOString());
      await runThreatWatch(db.client, { now: when });
    }
    expect(db.rows("threat_eval_jobs").filter((j) => j.status === "failed").length).toBeGreaterThan(0);
  });

  it("fans a newly published version out to every account", async () => {
    const db = seed();
    await runThreatWatch(db.client, { now: T0 });
    db.rows("threats")[1].current_version = 2;
    db.rows("threat_versions").push({ id: "v-new", threat_id: "t-kb", version: 2, snapshot: snapshot("exchange-kb", [KB_RULE], 2), published_at: iso(1) });
    db.rows("agent_devices")[0].last_seen_at = iso(-30);
    db.setNow(iso(2));
    const s = await runThreatWatch(db.client, { now: at(2) });
    expect(s.errors).toEqual([]);
    expect(s.owners.map((o) => o.ownerId).sort()).toEqual(["o1", "o2"]);
    expect(db.rows("threat_eval_jobs").filter((j) => j.kind === "threat_version" && j.catalogue_version === 2)).toHaveLength(1);
    // Same evidence, new version: the version moves, no event.
    expect(exposure(db, "t-kb", "device")).toMatchObject({ catalogue_version: 2 });
    expect(db.rows("threat_owner_summaries").find((r) => r.owner === "o1" && r.threat_id === "t-kb")).toMatchObject({ catalogue_version: 2 });
  });

  it("--skip-if-recent stops when another run just succeeded and nothing is queued", async () => {
    const db = seed();
    await runThreatWatch(db.client, { now: T0 });
    expect(await runThreatWatch(db.client, { now: at(1), skipIfRecent: true })).toMatchObject({ skipped: `another run succeeded at ${T0.toISOString()}` });
    expect((await runThreatWatch(db.client, { now: at(3), skipIfRecent: true })).skipped).toBeNull();
  });

  it("a dry run evaluates every account and writes nothing", async () => {
    const db = seed();
    const s = await runThreatWatch(db.client, { now: T0, dryRun: true });
    expect(s.errors).toEqual([]);
    expect(s.owners.map((o) => o.ownerId).sort()).toEqual(["o1", "o2"]);
    const o1 = s.owners.find((o) => o.ownerId === "o1")!;
    expect(o1.counts["t-kb"]).toMatchObject({ exposed: 1 });
    expect(o1.inserted).toBe(3); // web and service for NemesIIS, the device for the KB threat
    expect(db.writes).toEqual({});
  });

  it("reports a claim failure as an error", async () => {
    const db = seed();
    db.fail({ table: "rpc", op: "claim_threat_eval_jobs", message: "permission denied" });
    const s = await runThreatWatch(db.client, { now: T0 });
    expect(s.errors).toContain("Could not claim Threat Watch jobs: permission denied");
  });
});

describe("evaluateOwner", () => {
  it("throws when the stored assets can't be read", async () => {
    const db = seed();
    db.fail({ table: "threat_assets", op: "select", message: "boom" });
    const owner = { ownerId: "o1", plan: "pro", status: "active", isAdmin: false, slackWebhookUrl: null, teamsWebhookUrl: null };
    await expect(evaluateOwner(db.client, owner, await loadPublishedSnapshots(db.client), T0)).rejects.toThrow("Could not load assets: boom");
  });

  it("keeps device and kit out for a Basic account", async () => {
    const db = seed();
    const owner = { ownerId: "o1", plan: "basic", status: "active", isAdmin: false, slackWebhookUrl: null, teamsWebhookUrl: null };
    const r = await evaluateOwner(db.client, owner, await loadPublishedSnapshots(db.client), T0);
    expect(db.rows("threat_assets").map((a) => a.kind).sort()).toEqual(["service", "web_host"]);
    expect(r.counts["t-kb"]).toMatchObject({ exposed: 0 });
  });
});

describe("loadPublishedSnapshots", () => {
  it("fails without the KEV dates that set deadlines, unless the caller sets none", async () => {
    const db = seed();
    db.fail({ table: "threat_cves", op: "select", message: "timeout" });
    await expect(loadPublishedSnapshots(db.client)).rejects.toThrow("Could not load KEV dates: timeout");
    const threats = await loadPublishedSnapshots(db.client, { kevDates: false });
    expect(threats.length).toBeGreaterThan(0);
    expect(threats.every((t) => !("kevDateAdded" in t))).toBe(true);
  });

  // Every publish adds a version, so the versions of a modest catalogue pass
  // Supabase's 1,000-row cap well before the threats themselves do. A threat
  // whose version was cut off was left out of the run without a word.
  it("reads every threat, version and KEV date when there are more than one read returns", async () => {
    const db = seed();
    db.maxRows = 3;
    const many = Array.from({ length: 7 }, (_, i) => `t-many-${i}`);
    db.tables.threats.push(...many.map((id) => ({ id, slug: id, status: "published", current_version: 3 })));
    db.tables.threat_versions.push(...many.flatMap((id) => [1, 2, 3].map((version) => ({ id: `${id}-v${version}`, threat_id: id, version, snapshot: snapshot(id, IIS_PRESENCE_RULES, version), published_at: iso(-48) }))));
    db.tables.threat_cves = many.map((id) => ({ id: `${id}-cve`, threat_id: id, kev_date_added: "2026-12-01" }));

    const threats = await loadPublishedSnapshots(db.client);

    expect(threats.filter((t) => t.id.startsWith("t-many-")).map((t) => [t.id, t.version, t.kevDateAdded])).toEqual(many.map((id) => [id, 3, "2026-12-01"]));
  });

  it("skips drafts and unreadable snapshots", async () => {
    const db = seed();
    db.rows("threat_versions")[0].snapshot = { schema: 99 };
    expect((await loadPublishedSnapshots(db.client)).map((t) => t.slug)).toEqual(["exchange-kb"]);
  });

  it("throws on a failed read", async () => {
    const db = seed();
    db.fail({ table: "threats", op: "select", message: "nope" });
    await expect(loadPublishedSnapshots(db.client)).rejects.toThrow("Could not load published threats: nope");
  });
});

describe("assetWrite", () => {
  const asset = { kind: "web_host" as const, key: "h", label: "h", health: { state: "ok" as const }, observedAt: "2026-12-01T00:00:00.000Z", facts: { web: [] } };
  it("writes a new asset, skips an unchanged one, and keeps the last good facts when the source failed", () => {
    const w = assetWrite(asset, undefined)!;
    expect(w.facts_hash).toHaveLength(32);
    expect(assetWrite(asset, { id: "a", kind: "web_host", asset_key: "h", label: "h", facts: w.facts, facts_hash: w.facts_hash, last_seen_at: w.last_seen_at })).toBeNull();
    const broken = { ...asset, health: { state: "error" as const, note: "x" } };
    expect(assetWrite(broken, { id: "a", kind: "web_host", asset_key: "h", label: "h", facts: {}, facts_hash: "x", last_seen_at: null })).toBeNull();
    expect(assetWrite(broken, undefined)).toEqual({ label: "h", facts: {}, facts_hash: "", last_seen_at: null });
  });
});
