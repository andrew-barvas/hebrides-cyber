// Threat Watch alerts (docs/THREAT-WATCH.md §8, §18 phase 3 acceptance) run
// against the in-memory database, with the senders stubbed.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { foldEvents, planLedger, runThreatAlerts, takeLease, MAX_SEND_ATTEMPTS, RETRY_AFTER_HOURS, type AlertDeps } from "./alerts";
import { memoryDb, type MemoryDb } from "./testDb";

const OWNER = "owner-1";
const T1 = "threat-1";
const NOW = new Date("2026-12-15T12:00:00.000Z");
const at = (h: number) => new Date(NOW.getTime() + h * 3600_000);

type Row = Record<string, unknown>;

function exposure(id: string, asset: string, verdict: string, status: string | null, extra: Row = {}): Row {
  return {
    id, owner: OWNER, threat_id: T1, asset_id: asset, verdict, confidence: "medium", reason: verdict === "exposed" ? "version_in_range" : "patch_level_unknown",
    evidence: { source: "web_tech", observed: { product: "Microsoft IIS", version: "10.0" }, ruleId: "r1", catalogueVersion: 1, observedAt: NOW.toISOString() },
    status, check_error: null, assignee: null, first_alerted_at: null,
    first_seen_at: NOW.toISOString(), last_checked_at: NOW.toISOString(), last_changed_at: NOW.toISOString(), ...extra,
  };
}

let seq = 0;
const event = (exposureId: string, kind: string, from: string | null = null, to: string | null = null): Row => ({
  id: ++seq, exposure_id: exposureId, owner: OWNER, kind, from_value: from, to_value: to, at: NOW.toISOString(), detail: {},
});

function seed(opts: { plan?: string; kev?: boolean; severity?: string; exposures?: Row[]; events?: Row[]; extra?: Record<string, Row[]> } = {}): MemoryDb {
  const db = memoryDb({
    subscriptions: [{ owner: OWNER, plan: opts.plan ?? "pro", status: "active", slack_webhook_url: "https://hooks.slack.com/services/T/B/x", ms_teams_webhook_url: null }],
    users: [{ id: OWNER, email: "owner@example.test", is_admin: false }],
    threats: [{ id: T1, slug: "nemesiis", name: "NemesIIS", severity: opts.severity ?? "high", status: "published" }],
    threat_cves: [{ threat_id: T1, cve_id: "CVE-2026-0001", kev_date_added: opts.kev === false ? null : "2026-12-01" }],
    threat_assets: [
      { id: "a1", owner: OWNER, kind: "web_host", label: "shop.example" },
      { id: "a2", owner: OWNER, kind: "web_host", label: "www.example" },
    ],
    threat_exposures: opts.exposures ?? [],
    threat_exposure_events: opts.events ?? [],
    webhooks: [{ id: "wh1", owner: OWNER, url: "https://hooks.example.test/hc", secret: "whsec_x", failure_count: 0, disabled_at: null, events: ["scan.completed", "threat.exposure.opened", "threat.exposure.changed", "threat.exposure.resolved"] }],
    ...(opts.extra ?? {}),
  });
  db.setNow(NOW.toISOString());
  return db;
}

function stubDeps(over: Partial<AlertDeps> = {}) {
  return {
    sendEmail: vi.fn(async () => ({ ok: true })),
    sendSlack: vi.fn(async () => {}),
    sendTeams: vi.fn(async () => {}),
    forwardSiem: vi.fn(async () => {}),
    triggerOncall: vi.fn(async () => ({ sent: 0, errors: [] as string[] })),
    push: vi.fn(async () => {}),
    ...over,
  };
}

const subjects = (m: unknown) => (m as ReturnType<typeof vi.fn>).mock.calls.map((c) => (c[0] as { subject: string }).subject);

beforeEach(() => {
  process.env.THREAT_WATCH_ENABLED = "true";
  seq = 0;
});
afterEach(() => {
  delete process.env.THREAT_WATCH_ENABLED;
});

describe("planLedger (pure)", () => {
  const ex = { id: "e1", owner: OWNER, threat_id: T1, asset_id: "a1" };
  const change = (...kinds: string[]) => ({ exposureId: "e1", maxEventId: 9, kinds: new Set(kinds), firstFrom: { verdict: null, status: null } });

  it("opens a Possibly exposed alert at level 1", () => {
    const p = planLedger({ ...ex, verdict: "possibly_exposed", status: "open" }, change("first_assessed", "opened"), [], { severity: "high", kev: false });
    expect(p.insert).toEqual([expect.objectContaining({ verdict_rank: 1, route: "possibly" })]);
    expect(p.machine).toEqual({ type: "threat.exposure.opened", route: "possibly" });
  });

  it("adds a level 2 row on an upgrade, and calls it a change", () => {
    const p = planLedger({ ...ex, verdict: "exposed", status: "open" }, change("verdict_changed"), [{ verdict_rank: 1, route: "possibly" }], { severity: "high", kev: true });
    expect(p.insert).toEqual([expect.objectContaining({ verdict_rank: 2, route: "urgent" })]);
    expect(p.machine).toEqual({ type: "threat.exposure.changed", route: "urgent" });
  });

  it("adds nothing on a downgrade or new evidence", () => {
    const both = [{ verdict_rank: 1 as const, route: "possibly" as const }, { verdict_rank: 2 as const, route: "exposed" as const }];
    expect(planLedger({ ...ex, verdict: "possibly_exposed", status: "open" }, change("verdict_changed"), both, { severity: "high", kev: false }).insert).toEqual([]);
    const quiet = planLedger({ ...ex, verdict: "exposed", status: "open" }, change("evidence_changed"), both, { severity: "high", kev: false });
    expect(quiet).toEqual({ insert: [], clearExposure: false, machine: null });
  });

  it("clears the rows and resolves when the exposure closes", () => {
    const p = planLedger({ ...ex, verdict: "not_seen", status: "no_longer_seen" }, change("verdict_changed", "closed"), [{ verdict_rank: 2, route: "exposed" }], { severity: "high", kev: false });
    expect(p).toEqual({ insert: [], clearExposure: true, machine: { type: "threat.exposure.resolved", route: "exposed" } });
  });

  it("starts afresh on a reopen", () => {
    const p = planLedger({ ...ex, verdict: "exposed", status: "open" }, change("verdict_changed", "reopened"), [{ verdict_rank: 2, route: "exposed" }], { severity: "high", kev: false });
    expect(p.clearExposure).toBe(true);
    expect(p.insert).toHaveLength(1);
    expect(p.machine?.type).toBe("threat.exposure.opened");
  });

  it("folds events per exposure", () => {
    const f = foldEvents([
      { id: 1, exposure_id: "e1", owner: OWNER, kind: "verdict_changed", from_value: "possibly_exposed", to_value: "exposed" },
      { id: 4, exposure_id: "e1", owner: OWNER, kind: "verdict_changed", from_value: "exposed", to_value: "not_seen" },
    ]);
    expect(f.get("e1")).toMatchObject({ maxEventId: 4, firstFrom: { verdict: "possibly_exposed" } });
  });
});

describe("runThreatAlerts", () => {
  it("alerts once per asset per verdict level, as one digest per threat", async () => {
    const db = seed({
      exposures: [exposure("e1", "a1", "possibly_exposed", "open"), exposure("e2", "a2", "possibly_exposed", "open")],
      events: [event("e1", "first_assessed", null, "possibly_exposed"), event("e1", "opened", null, "open"), event("e2", "first_assessed", null, "possibly_exposed"), event("e2", "opened", null, "open")],
    });
    const deps = stubDeps();
    const s = await runThreatAlerts(db.client, { now: NOW, deps, siteUrl: "https://www.example.test" });
    expect(s.errors).toEqual([]);
    expect(subjects(deps.sendEmail)).toEqual(["Possibly exposed: NemesIIS (2 assets)"]);
    expect(deps.sendSlack).toHaveBeenCalledTimes(1);
    expect(db.rows("threat_alerts")).toHaveLength(2);
    expect(db.rows("threat_alerts").every((r) => r.notified_at === NOW.toISOString())).toBe(true);
    expect(db.rows("threat_exposures").every((r) => r.first_alerted_at === NOW.toISOString())).toBe(true);
    // Possibly exposed doesn't go to webhooks by default (§8.2).
    expect(db.rows("webhook_deliveries")).toEqual([]);
    expect(db.rows("audit_logs")).toEqual([expect.objectContaining({ action: "threat_alert.sent", owner: OWNER })]);

    // New evidence, and a run with nothing new: no second alert.
    db.rows("threat_exposure_events").push(event("e1", "evidence_changed", "possibly_exposed", "possibly_exposed"));
    await runThreatAlerts(db.client, { now: at(1), deps });
    await runThreatAlerts(db.client, { now: at(2), deps });
    expect(deps.sendEmail).toHaveBeenCalledTimes(1);
    expect(db.rows("threat_alerts")).toHaveLength(2);
    expect(db.rows("threat_watch_runs")).toEqual([expect.objectContaining({ job: "alerts", watermark_id: 5, last_started_at: null })]);
  });

  it("re-alerts on a Possibly → Exposed upgrade, urgently for a KEV threat, and sends the webhook event", async () => {
    const db = seed({ exposures: [exposure("e1", "a1", "possibly_exposed", "open")], events: [event("e1", "first_assessed", null, "possibly_exposed"), event("e1", "opened", null, "open")] });
    const deps = stubDeps();
    await runThreatAlerts(db.client, { now: NOW, deps });

    Object.assign(db.rows("threat_exposures")[0], { verdict: "exposed", reason: "version_in_range" });
    db.rows("threat_exposure_events").push(event("e1", "verdict_changed", "possibly_exposed", "exposed"));
    const s = await runThreatAlerts(db.client, { now: at(1), deps });
    expect(s.errors).toEqual([]);
    expect(subjects(deps.sendEmail)).toEqual(["Possibly exposed: NemesIIS (1 asset)", "Urgent: Exposed: NemesIIS (1 asset)"]);
    expect(db.rows("threat_alerts").map((r) => [r.verdict_rank, r.route])).toEqual([[1, "possibly"], [2, "urgent"]]);
    // Only the urgent one goes to their devices.
    expect(vi.mocked(deps.push).mock.calls).toEqual([[db.client, OWNER, "/dashboard/threats/nemesiis?account=owner-1"]]);

    const [delivery] = db.rows("webhook_deliveries");
    expect(delivery).toMatchObject({ webhook_id: "wh1", event_type: "threat.exposure.changed", status: "pending" });
    const payload = delivery.payload as { id: string; data: { exposure: Record<string, unknown>; threat: Record<string, unknown> } };
    expect(payload.id).toBe(delivery.event_id);
    expect(payload.data.threat).toMatchObject({ slug: "nemesiis", kev: true, cves: ["CVE-2026-0001"] });
    expect(payload.data.exposure).toMatchObject({ verdict: "exposed", previous_verdict: "possibly_exposed", asset: { kind: "web_host", label: "shop.example" } });
    expect(payload.data.exposure).not.toHaveProperty("evidence");
    // SIEM is Agency and up: not on Pro.
    expect(deps.forwardSiem).not.toHaveBeenCalled();
  });

  it("retries a failed channel on the next run and never repeats one that delivered", async () => {
    const db = seed({ exposures: [exposure("e1", "a1", "exposed", "open")], events: [event("e1", "first_assessed", null, "exposed"), event("e1", "opened", null, "open")] });
    const sendEmail = vi.fn().mockResolvedValueOnce({ ok: false, error: "provider down" }).mockResolvedValue({ ok: true });
    const deps = stubDeps({ sendEmail });
    const first = await runThreatAlerts(db.client, { now: NOW, deps });
    expect(first.errors.join(" ")).toContain("provider down");
    expect(db.rows("threat_alerts")[0]).toMatchObject({ notified_at: null, channels_sent: ["slack"], attempts: 1 });

    await runThreatAlerts(db.client, { now: at(1), deps });
    await runThreatAlerts(db.client, { now: at(2), deps });
    expect(sendEmail).toHaveBeenCalledTimes(2);
    expect(deps.sendSlack).toHaveBeenCalledTimes(1);
    expect(db.rows("threat_alerts")[0]).toMatchObject({ notified_at: at(1).toISOString(), channels_sent: ["slack", "email"] });
    // The opened webhook event was queued once, whatever the retries did.
    expect(db.rows("webhook_deliveries").map((d) => d.event_type)).toEqual(["threat.exposure.opened"]);
    // Nor is it listed twice, though the email failed first time.
    expect(db.rows("notices").map((n) => [n.person, n.kind, n.title, n.path])).toEqual([[OWNER, "threat-exposure", "Urgent: Exposed: NemesIIS (1 asset)", "/dashboard/threats/nemesiis?account=owner-1"]]);
  });

  it("lists an urgent alert for team admins too, and a routine one for the owner only", async () => {
    const extra = { teams: [{ id: "t", owner_id: OWNER }], team_members: [{ team_id: "t", user_id: "boss", role: "admin" }, { team_id: "t", user_id: "dev", role: "developer" }] };
    const told = async (verdict: string) => {
      const db = seed({ extra, exposures: [exposure("e1", "a1", verdict, "open")], events: [event("e1", "first_assessed", null, verdict), event("e1", "opened", null, "open")] });
      await runThreatAlerts(db.client, { now: NOW, deps: stubDeps() });
      return db.rows("notices").map((n) => n.person);
    };
    expect(await told("exposed")).toEqual([OWNER, "boss"]);
    expect(await told("possibly_exposed")).toEqual([OWNER]);
  });

  describe("the person responsible for the asset", () => {
    const team = { teams: [{ id: "t", owner_id: OWNER }], team_members: [{ team_id: "t", user_id: "dev", role: "developer" }] };
    const people = [{ id: OWNER, email: "owner@example.test", is_admin: false }, { id: "dev", email: "dev@example.test", is_admin: false }, { id: "gone", email: "gone@example.test", is_admin: false }];
    const world = (over: { on?: boolean; plan?: string; kind?: string; who?: string; extra?: Record<string, Row[]> } = {}) =>
      seed({
        plan: over.plan,
        exposures: [exposure("e1", "a1", "exposed", "open"), exposure("e2", "a2", "exposed", "open")],
        events: ["e1", "e2"].flatMap((e) => [event(e, "first_assessed", null, "exposed"), event(e, "opened", null, "open")]),
        extra: {
          ...team,
          users: people,
          threat_assets: [
            { id: "a1", owner: OWNER, kind: over.kind ?? "web_host", asset_key: "shop.example", label: "shop.example" },
            { id: "a2", owner: OWNER, kind: "web_host", asset_key: "www.example", label: "www.example" },
          ],
          assets: [
            { id: "r1", owner: OWNER, kind: over.kind ?? "web_host", asset_key: "shop.example", responsible_user: over.who ?? "dev" },
            { id: "r2", owner: OWNER, kind: "web_host", asset_key: "www.example", responsible_user: null },
            { id: "r3", owner: "owner-2", kind: "web_host", asset_key: "www.example", responsible_user: "dev" },
          ],
          threat_alert_routes: [{ owner: OWNER, channels: {}, extra_recipients: [], escalate_first_hours: 24, escalate_second_hours: 168, change_alerts: true, email_responsible: over.on ?? true }],
          ...over.extra,
        },
      });
    const emails = (deps: ReturnType<typeof stubDeps>) => (deps.sendEmail as ReturnType<typeof vi.fn>).mock.calls.map((c) => c[0] as { to: string[]; subject: string; html: string });

    it("hears about their own assets only, in an email of their own", async () => {
      const deps = stubDeps();
      const db = world();
      await runThreatAlerts(db.client, { now: NOW, deps });
      expect(emails(deps).map((m) => [m.to, m.subject])).toEqual([
        [["owner@example.test"], "Urgent: Exposed: NemesIIS (2 assets)"],
        [["dev@example.test"], "Urgent: Exposed: NemesIIS (1 asset)"],
      ]);
      expect(emails(deps)[1].html).toContain("shop.example");
      expect(emails(deps)[1].html).not.toContain("www.example");
      expect(emails(deps)[1].html).toContain("down as responsible");
      expect(db.rows("notices").filter((n) => n.person === "dev")).toHaveLength(1);
      expect(db.rows("threat_alerts").every((r) => r.notified_at !== null)).toBe(true);
    });

    it("is tried again alone when only their email failed", async () => {
      const sendEmail = vi.fn().mockResolvedValueOnce({ ok: true }).mockResolvedValueOnce({ ok: false, error: "provider down" }).mockResolvedValue({ ok: true });
      const deps = stubDeps({ sendEmail });
      const db = world();
      await runThreatAlerts(db.client, { now: NOW, deps });
      for (const h of [1, 2]) await runThreatAlerts(db.client, { now: at(h), deps });
      expect(emails(deps).map((m) => m.to[0])).toEqual(["owner@example.test", "dev@example.test", "dev@example.test"]);
      expect(deps.sendSlack).toHaveBeenCalledTimes(1);
    });

    it("isn't told when it's off, on Basic, for a device, once they've left, or twice", async () => {
      const told = async (over: Parameters<typeof world>[0]) => {
        const deps = stubDeps();
        await runThreatAlerts(world(over).client, { now: NOW, deps });
        return emails(deps).flatMap((m) => m.to);
      };
      const ownerOnly = ["owner@example.test"];
      expect(await told({ on: false })).toEqual(ownerOnly);
      expect(await told({ plan: "basic" })).toEqual(ownerOnly);
      expect(await told({ kind: "device" })).toEqual(ownerOnly);
      expect(await told({ who: "gone" })).toEqual(ownerOnly);
      expect(await told({ who: OWNER })).toEqual(ownerOnly);
      expect(await told({ extra: { threat_alert_routes: [{ owner: OWNER, channels: { urgent: { email: false } }, extra_recipients: [], escalate_first_hours: 24, escalate_second_hours: 168, change_alerts: true, email_responsible: true }] } })).toEqual([]);
      expect(await told({ extra: { team_members: [{ team_id: "t", user_id: "dev", role: "admin" }] } })).toEqual(["owner@example.test", "dev@example.test"]);
    });
  });

  it("gives up after too many failed attempts, and audits it", async () => {
    const db = seed({ plan: "basic", exposures: [exposure("e1", "a1", "exposed", "open")], events: [event("e1", "opened", null, "open")] });
    const deps = stubDeps({ sendEmail: vi.fn(async () => ({ ok: false, error: "bounced" })) });
    const last = RETRY_AFTER_HOURS[MAX_SEND_ATTEMPTS - 1];
    for (let i = 0; i <= last + 2; i++) await runThreatAlerts(db.client, { now: at(i), deps });
    expect(deps.sendEmail).toHaveBeenCalledTimes(MAX_SEND_ATTEMPTS);
    // Basic: email only, whatever is set up.
    expect(deps.sendSlack).not.toHaveBeenCalled();
    expect(db.rows("threat_alerts")[0].gave_up_at).toBe(at(last).toISOString());
    expect(db.rows("audit_logs").map((a) => a.action)).toContain("threat_alert.failed");
  });

  it("still delivers after the email provider has been down for a day and a half", async () => {
    const db = seed({ plan: "basic", exposures: [exposure("e1", "a1", "exposed", "open")], events: [event("e1", "opened", null, "open")] });
    let hour = 0;
    const deps = stubDeps({ sendEmail: vi.fn(async () => (hour < 36 ? { ok: false, error: "provider down" } : { ok: true })) });
    for (; hour <= 72; hour++) await runThreatAlerts(db.client, { now: at(hour), deps });
    expect(db.rows("threat_alerts")[0]).toMatchObject({ channels_sent: ["email"], gave_up_at: null });
    expect(db.rows("threat_alerts")[0].notified_at).not.toBeNull();
  });

  it("sends the urgent ones first, however long the others have waited", async () => {
    const db = seed({
      exposures: [exposure("e0", "a2", "possibly_exposed", "open", { threat_id: "threat-0" }), exposure("e1", "a1", "exposed", "open")],
      events: [event("e0", "opened", null, "open"), event("e1", "opened", null, "open")],
      extra: { threats: [{ id: "threat-0", slug: "minor", name: "Minor", severity: "low", status: "published" }, { id: T1, slug: "nemesiis", name: "NemesIIS", severity: "high", status: "published" }] },
    });
    const deps = stubDeps();
    await runThreatAlerts(db.client, { now: NOW, deps });
    expect(subjects(deps.sendEmail)).toEqual(["Urgent: Exposed: NemesIIS (1 asset)", "Possibly exposed: Minor (1 asset)"]);
  });

  describe("an exposure whose history was never written", () => {
    const lost = (over: Row = {}) => exposure("e1", "a1", "exposed", "open", { last_changed_at: at(-2).toISOString(), ...over });

    it("is alerted once, and not again when its history turns up", async () => {
      const db = seed({ exposures: [lost()] });
      const deps = stubDeps();
      const s = await runThreatAlerts(db.client, { now: NOW, deps });
      expect(s.errors).toEqual([]);
      expect(deps.sendEmail).toHaveBeenCalledTimes(1);
      await runThreatAlerts(db.client, { now: at(1), deps });
      db.rows("threat_exposure_events").push(event("e1", "first_assessed", null, "exposed"), event("e1", "opened", null, "open"));
      await runThreatAlerts(db.client, { now: at(2), deps });
      expect(subjects(deps.sendEmail)).toEqual(["Urgent: Exposed: NemesIIS (1 asset)"]);
      expect(db.rows("webhook_deliveries").map((d) => d.event_type)).toEqual(["threat.exposure.opened"]);
    });

    it("is alerted again when the lost part was that it got worse", async () => {
      const db = seed({ exposures: [lost()], extra: { threat_alerts: [{ id: "al1", owner: OWNER, threat_id: T1, asset_id: "a1", exposure_id: "e1", verdict_rank: 1, route: "possibly", channels_sent: ["email", "slack"], attempts: 1, created_at: at(-50).toISOString(), notified_at: at(-50).toISOString() }] } });
      const deps = stubDeps();
      await runThreatAlerts(db.client, { now: NOW, deps });
      expect(subjects(deps.sendEmail)).toEqual(["Urgent: Exposed: NemesIIS (1 asset)"]);
    });

    it.each([
      ["is being written now", { last_changed_at: at(-0.2).toISOString() }],
      ["is old news", { last_changed_at: at(-8 * 24).toISOString() }],
      ["somebody has picked up", { status: "in_progress" }],
      ["is closed", { status: "verified_fixed" }],
      ["isn't an exposure", { verdict: "error" }],
    ])("is left alone when it %s", async (_why, over) => {
      const deps = stubDeps();
      await runThreatAlerts(seed({ exposures: [lost(over)] }).client, { now: NOW, deps });
      expect(deps.sendEmail).not.toHaveBeenCalled();
    });

    it("doesn't hold up the other alerts when they can't be read", async () => {
      const db = seed({ exposures: [exposure("e1", "a1", "exposed", "open")], events: [event("e1", "opened", null, "open")] });
      db.fail({ table: "threat_exposures", op: "select", message: "boom", once: true });
      const deps = stubDeps();
      const s = await runThreatAlerts(db.client, { now: NOW, deps });
      expect(s.errors.join(" ")).toContain("boom");
      expect(deps.sendEmail).toHaveBeenCalledTimes(1);
    });
  });

  it("links to the account the alert is about, for someone who is on its team", async () => {
    const db = seed({ plan: "agency", exposures: [exposure("e1", "a1", "exposed", "open")], events: [event("e1", "opened", null, "open")] });
    const deps = stubDeps();
    await runThreatAlerts(db.client, { now: NOW, deps, siteUrl: "https://www.example.test" });
    const link = "https://www.example.test/dashboard/threats/nemesiis?account=owner-1";
    const mail = vi.mocked(deps.sendEmail).mock.calls[0] as unknown as [{ html: string }];
    expect(mail[0].html).toContain(`href="${link}"`);
    expect((vi.mocked(deps.sendSlack).mock.calls[0] as unknown as string[])[3]).toBe(link);
    expect((vi.mocked(deps.forwardSiem).mock.calls[0] as unknown as [unknown, unknown, { metadata: { links: unknown } }])[2].metadata.links).toEqual({ exposure: link });
  });

  it("alerts again after a fix is reopened, and sends resolved in between", async () => {
    const db = seed({ exposures: [exposure("e1", "a1", "exposed", "open")], events: [event("e1", "opened", null, "open")] });
    const deps = stubDeps();
    await runThreatAlerts(db.client, { now: NOW, deps });

    Object.assign(db.rows("threat_exposures")[0], { verdict: "not_seen", status: "no_longer_seen" });
    db.rows("threat_exposure_events").push(event("e1", "verdict_changed", "exposed", "not_seen"), event("e1", "closed", "open", "no_longer_seen"));
    await runThreatAlerts(db.client, { now: at(1), deps });
    expect(db.rows("threat_alerts")).toEqual([]);

    Object.assign(db.rows("threat_exposures")[0], { verdict: "exposed", status: "open" });
    db.rows("threat_exposure_events").push(event("e1", "verdict_changed", "not_seen", "exposed"), event("e1", "reopened", "no_longer_seen", "open"));
    await runThreatAlerts(db.client, { now: at(2), deps });
    expect(subjects(deps.sendEmail)).toEqual(["Urgent: Exposed: NemesIIS (1 asset)", "Urgent: Exposed: NemesIIS (1 asset)"]);
    expect(db.rows("webhook_deliveries").map((d) => d.event_type)).toEqual(["threat.exposure.opened", "threat.exposure.resolved", "threat.exposure.opened"]);
  });

  it("escalates an urgent exposure left open and unassigned, once per level", async () => {
    const db = seed({
      exposures: [exposure("e1", "a1", "exposed", "open")],
      extra: {
        threat_alerts: [{ id: "al1", owner: OWNER, threat_id: T1, asset_id: "a1", exposure_id: "e1", verdict_rank: 2, route: "urgent", channels_sent: ["email"], attempts: 1, created_at: at(-30).toISOString(), notified_at: at(-25).toISOString(), gave_up_at: null, escalated_first_at: null, escalated_second_at: null }],
        threat_watch_runs: [{ job: "alerts", watermark_id: 0, last_started_at: null }],
      },
    });
    const deps = stubDeps();
    const s = await runThreatAlerts(db.client, { now: NOW, deps });
    expect(s.escalations).toBe(1);
    expect(subjects(deps.sendEmail)).toEqual(["Not picked up yet: NemesIIS (1 asset)"]);
    expect(deps.triggerOncall).toHaveBeenCalledWith(db.client, OWNER, expect.objectContaining({ severity: "critical" }));
    await runThreatAlerts(db.client, { now: at(1), deps });
    expect(deps.sendEmail).toHaveBeenCalledTimes(1);

    // Still open a week after the alert: escalate again, even though it's assigned now.
    db.rows("threat_exposures")[0].assignee = OWNER;
    await runThreatAlerts(db.client, { now: at(150), deps });
    expect(subjects(deps.sendEmail)[1]).toBe("Still open: NemesIIS (1 asset)");
    expect(db.rows("threat_alerts")[0].escalated_second_at).toBe(at(150).toISOString());
    expect(db.rows("audit_logs").filter((a) => a.action === "threat_alert.escalated")).toHaveLength(2);
    expect(db.rows("notices").map((n) => n.title)).toEqual(["Not picked up: NemesIIS (1 asset)", "Still open: NemesIIS (1 asset)"]);
  });

  it.each([
    ["is still being retried", { attempts: 3, gave_up_at: null }],
    ["was given up on", { attempts: 9, gave_up_at: at(-1).toISOString() }],
  ])("escalates when the email went but a dead Slack link %s", async (_why, over) => {
    const db = seed({
      exposures: [exposure("e1", "a1", "exposed", "open")],
      extra: { threat_alerts: [{ id: "al1", owner: OWNER, threat_id: T1, asset_id: "a1", exposure_id: "e1", verdict_rank: 2, route: "urgent", channels_sent: ["email"], created_at: at(-25).toISOString(), notified_at: null, ...over }] },
    });
    const deps = stubDeps({ sendSlack: vi.fn(async () => { throw new Error("no_service"); }) });
    await runThreatAlerts(db.client, { now: NOW, deps });
    expect(subjects(deps.sendEmail)).toEqual(["Not picked up yet: NemesIIS (1 asset)"]);
  });

  it("doesn't escalate on Basic, or an assigned exposure before the second step", async () => {
    const row = { id: "al1", owner: OWNER, threat_id: T1, asset_id: "a1", exposure_id: "e1", verdict_rank: 2, route: "urgent", channels_sent: ["email"], attempts: 1, created_at: at(-30).toISOString(), notified_at: at(-25).toISOString(), gave_up_at: null, escalated_first_at: null, escalated_second_at: null };
    const basic = seed({ plan: "basic", exposures: [exposure("e1", "a1", "exposed", "open")], extra: { threat_alerts: [{ ...row }] } });
    const deps = stubDeps();
    await runThreatAlerts(basic.client, { now: NOW, deps });
    const assigned = seed({ exposures: [exposure("e1", "a1", "exposed", "open", { assignee: OWNER })], extra: { threat_alerts: [{ ...row }] } });
    await runThreatAlerts(assigned.client, { now: NOW, deps });
    expect(deps.sendEmail).not.toHaveBeenCalled();
  });

  it("sends nothing while another run holds the lease, or the switch is off", async () => {
    const held = seed({ exposures: [exposure("e1", "a1", "exposed", "open")], events: [event("e1", "opened")], extra: { threat_watch_runs: [{ job: "alerts", watermark_id: null, last_started_at: at(-0.1).toISOString() }] } });
    const deps = stubDeps();
    expect((await runThreatAlerts(held.client, { now: NOW, deps })).skipped).toBe("another alert run is in progress");
    // A lease left by a run that died is taken over.
    expect(await takeLease(held.client, at(1))).toBe(true);

    const off = seed({ exposures: [exposure("e1", "a1", "exposed", "open")], events: [event("e1", "opened")], extra: { tool_kill_switches: [{ tool_name: "threat_watch.alerts", disabled: true }] } });
    expect((await runThreatAlerts(off.client, { now: NOW, deps })).skipped).toBe("the threat_watch.alerts switch is off");
    expect(deps.sendEmail).not.toHaveBeenCalled();
  });

  it("doesn't move the watermark when the ledger write fails, so the next run tries again", async () => {
    const db = seed({ exposures: [exposure("e1", "a1", "exposed", "open")], events: [event("e1", "opened")] });
    db.fail({ table: "threat_alerts", op: "upsert", message: "boom", once: true });
    const deps = stubDeps();
    const s = await runThreatAlerts(db.client, { now: NOW, deps });
    expect(s.errors.join(" ")).toContain("boom");
    expect(db.rows("threat_watch_runs")[0].watermark_id ?? null).toBeNull();
    await runThreatAlerts(db.client, { now: at(1), deps });
    expect(deps.sendEmail).toHaveBeenCalledTimes(1);
  });

  it("goes to SIEM on Agency, with the event id", async () => {
    const db = seed({ plan: "agency", exposures: [exposure("e1", "a1", "exposed", "open")], events: [event("e1", "opened")] });
    const deps = stubDeps();
    await runThreatAlerts(db.client, { now: NOW, deps });
    expect(deps.forwardSiem).toHaveBeenCalledWith(db.client, OWNER, expect.objectContaining({ eventType: "threat.exposure.opened", severity: "critical", metadata: expect.objectContaining({ event_id: expect.stringMatching(/^evt_/) }) }));
  });

  it("does nothing while Threat Watch is off", async () => {
    delete process.env.THREAT_WATCH_ENABLED;
    const db = seed();
    expect((await runThreatAlerts(db.client, { now: NOW, deps: stubDeps() })).skipped).toBe("THREAT_WATCH_ENABLED is not true");
  });
});
