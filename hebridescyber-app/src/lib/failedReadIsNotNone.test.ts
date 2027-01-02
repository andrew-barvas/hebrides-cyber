// A Supabase read that fails returns no rows and an error, and never throws.
// Taken at face value it says "none", and here that would mean an alert nobody
// gets, a document that is wrong, or a date that is wrong for good. One failed
// read is tried again; one that keeps failing must stop, not carry on.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { send } = vi.hoisted(() => ({ send: vi.fn() }));
vi.mock("./email", async (original) => ({ ...(await original<typeof import("./email")>()), sendEmail: send }));

vi.mock("./ownership", async (original) => ({ ...(await original<typeof import("./ownership")>()), validateNoSsrf: vi.fn(async () => {}) }));

import { loadEvidencePack } from "./evidencePack";
import { syncFindingLifecycle } from "./findingLifecycle";
import { loadFindingsView } from "./findingsView";
import { excludeFalsePositives, loadTriageIndexForTarget } from "./findingTriage";
import { sendMonthlyDigest } from "./monthlyDigest";
import { triggerOncallAlerts } from "./oncallAlerts";
import { sendCriticalAlertEmail } from "./scanAlerts";
import { sendScanCompletionEmail } from "./scanCompletionEmail";
import { findPreviousFindings, type ScanReport } from "./scanReport";
import { forwardToSiem } from "./siemIntegration";
import { memoryDb } from "./threatWatch/testDb";
import { sendUptimeAlert } from "./uptimeAlerts";
import { dispatchScanCompletedWebhooks } from "./webhooks";

const SITE = "https://shop.example/";
const AT = "2026-12-20T03:10:00.000Z";
const FINDING = { severity: "critical" as const, title: "Exposed .git folder", detail: "d", checkId: "webapp.git-exposed" };

const seed = () =>
  memoryDb({
    subscriptions: [{ id: "s1", owner: "o1", plan: "pro", status: "active", notify_email: true, notify_score_threshold: null, notify_severity_min: null, slack_webhook_url: null, ms_teams_webhook_url: null }],
    users: [{ id: "o1", email: "owner@shop.example", company_name: "Shop Ltd", is_admin: false }],
    ticket_integrations: [{ id: "t1", owner: "o1", provider: "pagerduty", pagerduty_routing_key: "key", opsgenie_api_key: null, region: null }],
    webhooks: [{ id: "w1", owner: "o1", url: "https://hooks.shop.example/hc", secret: "whsec_x", failure_count: 0, disabled_at: null, events: null }],
    siem_integrations: [{ id: "x1", owner: "o1", type: "webhook", endpoint: "https://siem.shop.example/hc", auth_header: null, format: "json", event_types: ["scan.completed"], enabled: true }],
    scans: [{ id: "old", owner: "o1", target_url: SITE, status: "completed", created_at: "2026-12-01T03:00:00.000Z", scan_results: [{ results: { findings: [FINDING] } }] }],
  });

const report: ScanReport = {
  scan_id: "scan-1", target_url: SITE, status: "completed", created_at: AT, score: 60, new_finding_count: 1, fixed_findings: [], critical_paths: [],
  findings: [{ check_id: FINDING.checkId, severity: "critical", title: FINDING.title, detail: "d", remediation: null, status: "new" }],
};

const fetched = vi.fn();
beforeEach(() => {
  send.mockReset().mockResolvedValue({ ok: true });
  fetched.mockReset().mockImplementation(async () => new Response("{}", { status: 202 }));
  vi.stubGlobal("fetch", fetched);
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("an alert goes out although one read failed", () => {
  const flaky = (table: string) => {
    const db = seed();
    db.fail({ table, op: "select", message: "connection reset", once: true });
    return db.client;
  };

  it.each(["subscriptions", "users"])("critical-finding email, %s", async (table) => {
    await sendCriticalAlertEmail(flaky(table), "o1", report);
    expect(send).toHaveBeenCalledTimes(1);
  });

  it.each(["subscriptions", "users"])("scan-completed email, %s", async (table) => {
    await sendScanCompletionEmail(flaky(table), "o1", report);
    expect(send).toHaveBeenCalledTimes(1);
  });

  it.each(["subscriptions", "users"])("site-down message, %s", async (table) => {
    expect(await sendUptimeAlert(flaky(table), "o1", "down", SITE)).toBe(true);
    expect(send).toHaveBeenCalledTimes(1);
  });

  it("on-call page", async () => {
    await triggerOncallAlerts(flaky("ticket_integrations"), "o1", report);
    expect(fetched).toHaveBeenCalledTimes(1);
  });

  it("webhook", async () => {
    await dispatchScanCompletedWebhooks(flaky("webhooks"), "o1", report);
    expect(fetched).toHaveBeenCalled();
  });

  it("SIEM event", async () => {
    await forwardToSiem(flaky("siem_integrations"), "o1", { eventType: "scan.completed", timestamp: AT, actorId: "o1", resourceType: "scan", resourceId: "scan-1", severity: "high" } as Parameters<typeof forwardToSiem>[2]);
    expect(fetched).toHaveBeenCalled();
  });
});

describe("site-down message", () => {
  it("says it wasn't sent when the email is refused", async () => {
    send.mockResolvedValue({ ok: false, error: "domain not verified" });
    expect(await sendUptimeAlert(seed().client, "o1", "down", SITE)).toBe(false);
  });
});

describe("the scan before this one", () => {
  const find = (db: ReturnType<typeof seed>) => findPreviousFindings(db.client, "o1", "scan-1", SITE, AT);

  it("is still found when one read failed: with none, nobody is told what is new", async () => {
    const db = seed();
    db.fail({ table: "scans", op: "select", message: "timeout", once: true });
    expect(await find(db)).toHaveLength(1);
  });

  it("isn't called missing when it can't be read", async () => {
    const db = seed();
    db.fail({ table: "scans", op: "select", message: "timeout" });
    await expect(find(db)).rejects.toThrow(/earlier scans: timeout/);
  });

  it("isn't recorded as no history: every finding would be first seen today, for good", async () => {
    const db = seed();
    db.fail({ table: "scans", op: "select", message: "timeout" });
    const synced = await syncFindingLifecycle(db.client, { ownerId: "o1", scanId: "scan-1", targetUrl: SITE, scanAt: AT, findings: [FINDING], extendedCheckIds: new Set(), extended: undefined });
    expect(synced).toBeNull();
    expect(db.rows("finding_lifecycle")).toEqual([]);
  });
});

describe("what the owner already decided", () => {
  const triage = { id: "tr1", owner: "o1", target_host: "shop.example", check_id: FINDING.checkId, state: "false_positive", reason: "ours", expires_at: null, created_at: AT, updated_at: AT };

  it("still counts when one read failed", async () => {
    const db = memoryDb({ finding_triage: [triage] });
    db.fail({ table: "finding_triage", op: "select", message: "timeout", once: true });
    const { host, index } = await loadTriageIndexForTarget(db.client, "o1", SITE, new Date(AT));
    expect(excludeFalsePositives([FINDING], host as string, index)).toEqual([]);
  });

  it("their fix-by dates aren't replaced with the standard ones", async () => {
    const db = seed();
    db.fail({ table: "sla_policies", op: "select", message: "timeout" });
    db.tables.subscriptions[0].plan = "agency";
    expect(await loadFindingsView(db.client, "o1", new Date(AT))).toMatchObject({ ok: true, data: { deadlinesUnread: true } });
  });
});

describe("the insurance and Cyber Essentials evidence pack", () => {
  it("is made when everything can be read", async () => {
    expect((await loadEvidencePack(seed().client, "o1", new Date(AT))).company).toBe("Shop Ltd");
  });

  it.each(["ce_self_assessment", "ce_profiles", "m365_tenants", "workspace_connections", "users", "agent_devices"])("isn't made when %s can't be read", async (table) => {
    const db = seed();
    db.fail({ table, op: "select", message: "timeout" });
    await expect(loadEvidencePack(db.client, "o1", new Date(AT))).rejects.toThrow();
  });
});

describe("the monthly digest", () => {
  it("reports an owner whose email couldn't be read, rather than skipping them as having none", async () => {
    const db = seed();
    db.tables.monitored_targets = [{ id: "m1", owner: "o1", target_url: SITE }];
    db.fail({ table: "users", op: "select", message: "timeout" });
    const r = await sendMonthlyDigest(db.client).catch((err: Error) => ({ threw: err.message }));
    expect(JSON.stringify(r)).toContain("timeout");
  });
});
