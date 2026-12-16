import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { rule } from "../../../bench/threatWatch/fixtures";
import type { MatchRule } from "./catalogue";
import { updateExposure } from "./exposureUpdate";
import { findThreatRecheckForJob, hostOfAssetKey, outcomeFor, RECHECK_TIMEOUT_HOURS, recheckKind, rechecksPaused, requestRecheck, settleThreatRecheckForJob, unreadReason } from "./recheck";
import { evaluateOwner, loadPublishedSnapshots } from "./runner";
import { runFixTrackerSweep, stampBreaches } from "./sweep";
import { memoryDb, type MemoryDb } from "./testDb";
import { loadThreatReport, loadTracker } from "./tracker";

const T0 = new Date("2026-12-14T06:00:00.000Z");
const at = (hours: number) => new Date(T0.getTime() + hours * 3_600_000);
const iso = (hours: number) => at(hours).toISOString();
const owner = { ownerId: "o1", plan: "pro", status: "active", isAdmin: false, slackWebhookUrl: null, teamsWebhookUrl: null } as never;

const APACHE: MatchRule = rule({ id: "web-apache", source: "web_tech", product: "Apache", vulnerable_if: { version_in: [{ endExcluding: "2.4.60" }] } });
const SSH: MatchRule = rule({ id: "svc-ssh", source: "service", product: "OpenSSH", vulnerable_if: { version_in: [{ endExcluding: "9.8" }] } });
const STEPS = [{ text: "Rotate the keys.", linkUrl: null }];

const results = (apache: string | null, ssh: string | "failed" | "absent" | "closed" = "absent", fingerprint = "checked") => ({
  fingerprint: { status: fingerprint, technologies: apache === null ? [] : [{ name: "Apache", version: apache, category: "web-server", confidence: "high", source: "header" }], riskySoftware: [] },
  ...(ssh === "absent"
    ? {}
    : { extended: { nmap: ssh === "failed" ? { status: "error", ports: [] } : { status: "completed", ports: ssh === "closed" ? [] : [{ port: 22, protocol: "tcp", state: "open", service: "ssh", product: "OpenSSH", productVersion: ssh }] } } }),
});

function seed(): MemoryDb {
  const snapshot = {
    schema: 1, version: 1, publishedAt: iso(-48), changeNote: null, slug: "t", name: "Big one", severity: "high", summary: "", affectedText: "", fixText: "", mitigationText: null, blogSlug: null,
    disclosedAt: "2026-12-10", cves: ["CVE-2026-1111"], rules: [APACHE, SSH], safeChecks: [], guidance: { fix: [], afterPatch: STEPS }, sources: [],
  };
  const db = memoryDb({
    subscriptions: [{ owner: "o1", plan: "pro", status: "active", slack_webhook_url: null, ms_teams_webhook_url: null }],
    users: [{ id: "o1", email: "owner@example.test", is_admin: false }],
    threats: [{ id: "t1", slug: "big-one", status: "published", current_version: 1, published_at: iso(-48) }],
    threat_versions: [{ threat_id: "t1", version: 1, snapshot, published_at: iso(-48) }],
    threat_cves: [{ threat_id: "t1", cve_id: "CVE-2026-1111", kev_date_added: "2026-12-12" }],
    scans: [{ id: "s1", owner: "o1", target_url: "https://www.example.test/shop", status: "completed", created_at: iso(-2), completed_at: iso(-2) }],
    scan_results: [{ scan_id: "s1", results: results("2.4.58", "9.6") }],
  });
  db.setNow(T0.toISOString());
  return db;
}

const deps = (over = {}) => ({
  isDomainVerified: vi.fn(async () => true),
  validateNoSsrf: vi.fn(async () => "203.0.113.1"),
  checkRateLimit: vi.fn(async () => ({ allowed: true, retryAfterSeconds: 0 })),
  dispatchWeb: vi.fn(async () => true),
  dispatchPortTools: vi.fn(async () => true),
  ...over,
});

let db: MemoryDb;
beforeEach(async () => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  vi.spyOn(console, "error").mockImplementation(() => {});
  db = seed();
  await evaluateOwner(db.client, owner, await loadPublishedSnapshots(db.client), T0);
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

const exposureOf = (kind: string) => {
  const asset = db.rows("threat_assets").find((a) => a.kind === kind)!;
  return db.rows("threat_exposures").find((e) => e.asset_id === asset.id)!;
};
const ask = (kind = "web_host", d = deps(), now = at(1)) => requestRecheck(db.client, { ownerId: "o1", actorId: "u1", exposureId: exposureOf(kind).id as string, now, deps: d as never });
/** The worker ran the job: a finished recheck that read these versions. */
const ranWith = (r: unknown, hours = 2) => {
  const job = db.rows("scan_jobs").at(-1)!;
  db.rows("scans").push({ id: "s2", owner: "o1", target_url: job.target_url, status: "rechecked", created_at: iso(hours), completed_at: iso(hours) });
  db.rows("version_reads").push({ scan_id: "s2", owner: "o1", evidence: r, read_at: iso(hours) });
  Object.assign(job, { status: "completed", scan_id: "s2" });
  return job.id as string;
};

describe("requestRecheck", () => {
  it("queues one job for the asset's site, carrying only its version check", async () => {
    const d = deps();
    const r = await ask("web_host", d);
    expect(r).toMatchObject({ ok: true, recheck: { status: "queued", requestedAt: iso(1) } });
    const [recheck] = db.rows("threat_rechecks");
    expect(recheck).toMatchObject({ owner: "o1", exposure_id: exposureOf("web_host").id, requested_by: "u1", checks: ["builtin.web-version"], status: "queued" });
    expect(db.rows("scan_jobs")).toHaveLength(1);
    expect(db.rows("scan_jobs")[0]).toMatchObject({ id: recheck.scan_job_id, owner: "o1", target_url: "https://www.example.test/shop", status: "pending", scan_profile: "exposure" });
    expect(d.dispatchWeb).toHaveBeenCalledTimes(1);
    expect(d.dispatchPortTools).not.toHaveBeenCalled();
    expect(d.checkRateLimit.mock.calls).toEqual([
      ["o1", "threat-recheck", { max: 10, windowSeconds: 3600 }],
      [exposureOf("web_host").asset_id, "threat-recheck-asset", { max: 1, windowSeconds: 3600 }],
    ]);
    expect(db.rows("audit_logs").at(-1)).toMatchObject({ action: "threat_exposure.recheck_requested", owner: "o1", actor: "u1" });
    expect(db.rows("threat_exposure_events").at(-1)).toMatchObject({ kind: "recheck_requested", actor: "u1" });
  });

  it("sends a service to a worker with the port tools", async () => {
    const d = deps({ dispatchPortTools: vi.fn(async () => false) });
    const r = await ask("service", d);
    expect(r).toMatchObject({ ok: true, message: expect.stringContaining("within a day") });
    expect(db.rows("threat_rechecks")[0].checks).toEqual(["builtin.service-version"]);
    expect(d.dispatchWeb).not.toHaveBeenCalled();
  });

  it("answers an open recheck before spending a rate limit", async () => {
    await ask();
    const d = deps();
    expect(await ask("web_host", d)).toMatchObject({ ok: false, status: 409, code: "already_running" });
    expect(d.checkRateLimit).not.toHaveBeenCalled();
    expect(db.rows("scan_jobs")).toHaveLength(1);
  });

  it("says no, and queues nothing, for each thing that should stop it", async () => {
    expect(await ask("web_host", deps({ isDomainVerified: vi.fn(async () => false) }))).toMatchObject({ status: 409, code: "domain_not_verified" });
    expect(await ask("web_host", deps({ validateNoSsrf: vi.fn(async () => { throw new Error("private"); }) }))).toMatchObject({ status: 409, code: "not_reachable" });
    expect(await ask("web_host", deps({ checkRateLimit: vi.fn(async () => ({ allowed: false, retryAfterSeconds: 99 })) }))).toMatchObject({ status: 429, retryAfterSeconds: 99 });
    expect(await ask("web_host", deps({ checkRateLimit: vi.fn(async (_k: string, ns?: string) => ({ allowed: ns !== "threat-recheck-asset", retryAfterSeconds: 5 })) }))).toMatchObject({ status: 429, error: expect.stringContaining("hour") });
    db.rows("tool_kill_switches").push({ tool_name: "threat_watch.safe_checks", disabled: true });
    expect(await ask()).toMatchObject({ status: 503, code: "paused" });
    expect(await rechecksPaused(db.client)).toBe(true);
    db.tables.tool_kill_switches = [];
    db.fail({ table: "tool_kill_switches", op: "select", message: "boom", once: true });
    expect(await ask()).toMatchObject({ status: 503, code: "paused" });
    exposureOf("web_host").status = "verified_fixed";
    expect(await ask()).toMatchObject({ status: 409, code: "nothing_open" });
    expect(await requestRecheck(db.client, { ownerId: "o2", actorId: "u1", exposureId: exposureOf("web_host").id as string, deps: deps() as never })).toMatchObject({ status: 404 });
    expect(db.rows("scan_jobs")).toHaveLength(0);
    expect(db.rows("threat_rechecks")).toHaveLength(0);
  });

  it("explains what to do for a device or office kit instead", async () => {
    const asset = db.rows("threat_assets").find((a) => a.kind === "web_host")!;
    const id = exposureOf("web_host").id as string;
    const tryIt = () => requestRecheck(db.client, { ownerId: "o1", actorId: "u1", exposureId: id, deps: deps() as never });
    asset.kind = "device";
    expect(await tryIt()).toMatchObject({ status: 409, code: "not_scannable", error: expect.stringContaining("once a day") });
    asset.kind = "kit_item";
    expect(await tryIt()).toMatchObject({ code: "not_scannable", error: expect.stringContaining("Kit Watch") });
    expect(["web_host", "service", "device", "kit_item"].map((k) => recheckKind(k as never))).toEqual(["scan", "scan", "agent", "kit"]);
  });

  it("leaves nothing behind when the job can't be queued, and waits for migration 097", async () => {
    db.fail({ table: "scan_jobs", op: "insert", message: "boom", once: true });
    expect(await ask()).toMatchObject({ status: 500 });
    expect(db.rows("threat_rechecks")).toHaveLength(0);
    db.fail({ table: "threat_rechecks", op: "select", message: "none", code: "42P01", once: true });
    expect(await ask()).toMatchObject({ status: 503 });
  });
});

describe("settling a recheck", () => {
  it("a fixed version is what confirms the fix", async () => {
    await ask();
    const jobId = ranWith(results("2.4.62"));
    expect(await settleThreatRecheckForJob(db.client, jobId, at(2))).toMatchObject({ outcome: "fixed" });
    expect(exposureOf("web_host")).toMatchObject({ status: "verified_fixed", verified_at: iso(2) });
    expect(db.rows("threat_rechecks")[0]).toMatchObject({ status: "settled", outcome: "fixed", scan_id: "s2", settled_at: iso(2) });
    expect(db.rows("threat_exposure_events").at(-1)).toMatchObject({ kind: "rechecked", to_value: "fixed", actor: null });
    expect(db.rows("audit_logs").map((a) => a.action)).toEqual(["threat_exposure.recheck_requested", "threat_exposure.verified", "threat_exposure.rechecked"]);
    // Asking again what happened changes nothing.
    expect(await settleThreatRecheckForJob(db.client, jobId, at(3))).toBeNull();
  });

  it("the same version is still affected", async () => {
    await ask();
    expect(await settleThreatRecheckForJob(db.client, ranWith(results("2.4.58")), at(2))).toMatchObject({ outcome: "still_affected" });
    expect(exposureOf("web_host").status).toBe("open");
  });

  it("software that just isn't visible any more isn't called fixed", async () => {
    await ask();
    expect(await settleThreatRecheckForJob(db.client, ranWith(results(null)), at(2))).toMatchObject({ outcome: "not_seen" });
    expect(exposureOf("web_host").status).not.toBe("verified_fixed");
  });

  it("a check that failed is Couldn't check, and the exposure stays open", async () => {
    await ask();
    expect(await settleThreatRecheckForJob(db.client, ranWith(results(null, "absent", "error")), at(2))).toMatchObject({ outcome: "couldnt_check" });
    expect(exposureOf("web_host").status).toBe("open");
  });

  it("a page that blocked the check can't clear a site", async () => {
    await ask();
    const blocked = results(null);
    expect(await settleThreatRecheckForJob(db.client, ranWith({ ...blocked, fingerprint: { ...blocked.fingerprint, httpStatus: 403 } }), at(2))).toMatchObject({ outcome: "couldnt_check" });
    expect(exposureOf("web_host")).toMatchObject({ status: "open", verdict: "exposed" });
  });

  it("another scan that finished since only answers if it ran the same check", async () => {
    await ask("service");
    const jobId = ranWith(results(null, "9.9"));
    // An on-demand scan, without the port tools, finished a minute later.
    db.rows("scans").push({ id: "s9", owner: "o1", target_url: "https://www.example.test/", status: "completed", created_at: iso(2.5), completed_at: iso(2.5) });
    db.rows("scan_results").push({ scan_id: "s9", results: results("2.4.58"), created_at: iso(2.5) });
    expect(await settleThreatRecheckForJob(db.client, jobId, at(3))).toMatchObject({ outcome: "couldnt_check" });
    expect(db.rows("threat_rechecks")[0].note).toContain("Another scan of this site");
  });

  it("a worker without the port tools can't clear a service", async () => {
    await ask("service");
    expect(await settleThreatRecheckForJob(db.client, ranWith(results("2.4.62")), at(2))).toMatchObject({ outcome: "couldnt_check" });
    expect(exposureOf("service")).toMatchObject({ status: "open", verdict: "exposed" });
  });

  it("a failed job is Couldn't check", async () => {
    await ask();
    db.rows("scan_jobs")[0].status = "failed";
    expect(await settleThreatRecheckForJob(db.client, db.rows("scan_jobs")[0].id as string, at(2))).toMatchObject({ outcome: "couldnt_check" });
    expect(exposureOf("web_host")).toMatchObject({ status: "open", verdict: "exposed" });
  });

  it("leaves other jobs, and jobs still running, alone", async () => {
    await ask();
    const jobId = db.rows("scan_jobs")[0].id as string;
    expect(await settleThreatRecheckForJob(db.client, jobId, at(2))).toBeNull();
    expect(await findThreatRecheckForJob(db.client, "another-job")).toBeNull();
    db.fail({ table: "threat_rechecks", op: "select", message: "none", code: "42P01", once: true });
    expect(await findThreatRecheckForJob(db.client, jobId)).toBeNull();
    db.fail({ table: "threat_rechecks", op: "select", message: "boom", once: true });
    await expect(findThreatRecheckForJob(db.client, jobId)).rejects.toThrow("boom");
  });

  it("an engine failure leaves it for the sweep, which settles it", async () => {
    await ask();
    const jobId = ranWith(results("2.4.62"));
    db.fail({ table: "threat_assets", op: "select", message: "boom", once: true });
    await expect(settleThreatRecheckForJob(db.client, jobId, at(2))).rejects.toThrow("boom");
    expect(db.rows("threat_rechecks")[0].status).toBe("queued");
    expect(await runFixTrackerSweep(db.client, at(3))).toMatchObject({ rechecksSettled: 1, errors: [] });
    expect(db.rows("threat_rechecks")[0].outcome).toBe("fixed");
  });

  it("the sweep gives up on one that never ran, as Couldn't check", async () => {
    await ask();
    expect(await runFixTrackerSweep(db.client, at(2))).toMatchObject({ rechecksSettled: 0 });
    expect(await runFixTrackerSweep(db.client, at(2 + RECHECK_TIMEOUT_HOURS))).toMatchObject({ rechecksSettled: 1 });
    expect(db.rows("threat_rechecks")[0]).toMatchObject({ outcome: "couldnt_check" });
    expect(exposureOf("web_host").status).toBe("open");
  });

  it("ends as Couldn't check when the plan has lapsed", async () => {
    await ask();
    db.rows("subscriptions")[0].status = "cancelled";
    expect(await settleThreatRecheckForJob(db.client, ranWith(results("2.4.62")), at(2))).toMatchObject({ outcome: "couldnt_check" });
  });
});

describe("the pure halves", () => {
  it("unreadReason wants the source each check reads", () => {
    const web = ["builtin.web-version"];
    const svc = ["builtin.service-version"];
    expect(unreadReason(web, results("1") as never)).toBeNull();
    expect(unreadReason(web, results("1", "absent", "error") as never)).toBeTruthy();
    expect(unreadReason(svc, results("1", "9.8") as never)).toBeNull();
    expect(unreadReason(svc, results("1", "failed") as never)).toBeTruthy();
    expect(unreadReason(svc, results("1") as never)).toBeTruthy();
    expect(unreadReason(web, null)).toBeTruthy();
  });

  it("outcomeFor never turns an error or an absence into fixed", () => {
    expect(outcomeFor(null).outcome).toBe("couldnt_check");
    expect(outcomeFor({ verdict: "exposed", status: "open", check_error: { reason: "source_failed" } } as never).outcome).toBe("couldnt_check");
    expect(outcomeFor({ verdict: "error", status: "open", check_error: null } as never).outcome).toBe("couldnt_check");
    expect(outcomeFor({ verdict: "not_seen", status: "no_longer_seen", check_error: null } as never).outcome).toBe("not_seen");
    expect(outcomeFor({ verdict: "possibly_exposed", status: "patched_unverified", check_error: null } as never).outcome).toBe("still_affected");
    expect(outcomeFor({ verdict: "not_seen", status: "verified_fixed", check_error: null } as never).outcome).toBe("fixed");
  });

  it("hostOfAssetKey", () => {
    expect([hostOfAssetKey("www.example.test:22/tcp"), hostOfAssetKey("www.example.test")]).toEqual(["www.example.test", "www.example.test"]);
  });
});

describe("deadlines", () => {
  it("are set when an exposure opens, and a missed one is stamped once", async () => {
    expect(exposureOf("web_host").due_at).toBe(iso(14 * 24));
    expect(await stampBreaches(db.client, at(24))).toEqual({ stamped: 0, errors: [] });
    exposureOf("service").status = "risk_accepted";
    expect(await stampBreaches(db.client, at(15 * 24))).toEqual({ stamped: 1, errors: [] });
    expect(exposureOf("web_host").sla_breached_at).toBe(iso(15 * 24));
    expect(exposureOf("service").sla_breached_at ?? null).toBeNull();
    expect(db.rows("threat_exposure_events").at(-1)).toMatchObject({ kind: "deadline_missed" });
    expect(await stampBreaches(db.client, at(16 * 24))).toEqual({ stamped: 0, errors: [] });
    db.fail({ table: "threat_exposures", op: "update", message: "boom", once: true });
    expect((await stampBreaches(db.client, at(16 * 24))).errors).toHaveLength(1);
  });

  it("a KEV listing that came later brings the deadline forward", async () => {
    db.rows("threat_cves")[0].kev_date_added = "2026-12-16";
    exposureOf("web_host").due_at = iso(30 * 24);
    await evaluateOwner(db.client, owner, await loadPublishedSnapshots(db.client), at(3 * 24));
    expect(exposureOf("web_host").due_at).toBe("2026-12-30T00:00:00.000Z");
  });
});

// ---- The read side, over the same history ----

const track = (kind = "web_host", over = {}) => loadTracker(db.client, { exposureId: exposureOf(kind).id as string, ownerId: "o1", callerId: "o1", role: "owner", canAct: true, now: at(3), ...over });

describe("loadTracker", () => {
  it("shows where the fix stands, what comes next and the checklist", async () => {
    await ask();
    const r = await track();
    expect(r.ok && r.tracker).toMatchObject({
      status: "open",
      nextStatuses: ["in_progress", "patched_unverified"],
      dueAt: iso(14 * 24),
      overdue: false,
      canAct: true,
      timeline: { disclosedAt: "2026-12-10", kevDateAdded: "2026-12-12", openedAt: iso(0), state: "open", within14: "pending" },
      risk: { available: true, pending: null, accepted: null, canRequest: true, canDecide: false, selfApproval: false },
      checklist: [{ position: 0, text: "Rotate the keys.", done: null }],
      recheck: { kind: "scan", available: true, latest: { state: "queued", outcome: null } },
      people: [{ id: "o1", email: "owner@example.test", role: "owner" }],
    });
    expect(r.ok && r.tracker.history[0]).toMatchObject({ kind: "recheck_requested", actor: "u1" });
    db.rows("scan_jobs")[0].status = "running";
    const running = await track();
    expect(running.ok && running.tracker.recheck.latest?.state).toBe("running");
  });

  it("a viewer can read it and change nothing", async () => {
    const r = await track("web_host", { callerId: "v1", role: "auditor", canAct: false });
    expect(r.ok && r.tracker).toMatchObject({ canAct: false, nextStatuses: [], risk: { canRequest: false, canDecide: false }, recheck: { available: false } });
  });

  it("has no checklist for an asset that was never Exposed", async () => {
    exposureOf("web_host").verdict = "possibly_exposed";
    db.tables.threat_exposure_events = [];
    const r = await track();
    expect(r.ok && r.tracker.checklist).toBeNull();
  });

  it("still loads before migration 097, without the parts that need it", async () => {
    for (const table of ["threat_risk_acceptances", "threat_checklist_progress", "threat_rechecks"]) db.fail({ table, op: "select", message: "none", code: "42P01" });
    const r = await track();
    expect(r.ok && r.tracker).toMatchObject({ checklist: null, risk: { available: false, canRequest: false }, recheck: { available: false, latest: null }, nextStatuses: ["in_progress", "patched_unverified"] });
  });

  it("says when a device's agent is next due", async () => {
    const asset = db.rows("threat_assets").find((a) => a.kind === "web_host")!;
    const id = exposureOf("web_host").id as string;
    Object.assign(asset, { kind: "device", asset_key: "device:d1" });
    db.rows("agent_devices").push({ id: "d1", last_seen_at: iso(0) });
    const r = await loadTracker(db.client, { exposureId: id, ownerId: "o1", callerId: "o1", role: "owner", canAct: true, now: at(3) });
    expect(r.ok && r.tracker.recheck).toMatchObject({ kind: "agent", nextReportAt: iso(24), description: null });
  });

  it("is an error, not an empty page, when something can't be read", async () => {
    expect(await track("web_host", { ownerId: "o2" })).toMatchObject({ ok: false, status: 404 });
    for (const table of ["threat_exposure_events", "threat_assets", "threat_versions", "threat_rechecks"]) {
      db.fail({ table, op: "select", message: "boom", once: true });
      expect(await track()).toMatchObject({ ok: false, status: 500 });
    }
  });
});

describe("loadThreatReport", () => {
  const report = async (opts = {}) => {
    const r = await loadThreatReport(db.client, "o1", { now: at(48), ...opts });
    if (!r.ok) throw new Error(r.error);
    return r.threats;
  };

  it("its numbers are the event log's", async () => {
    exposureOf("web_host").first_alerted_at = iso(1);
    exposureOf("service").first_alerted_at = iso(1);
    const updated = await updateExposure(db.client, { ownerId: "o1", actorId: "u1", threatId: "t1", exposureId: exposureOf("web_host").id as string, update: { status: "patched_unverified" }, source: "dashboard", now: at(20) } as never);
    expect(updated).toMatchObject({ ok: true });
    await ask("web_host", deps(), at(21));
    await settleThreatRecheckForJob(db.client, ranWith(results("2.4.62"), 22), at(22));

    const [t] = await report();
    const id = exposureOf("web_host").id as string;
    const log = db.rows("threat_exposure_events").filter((e) => e.exposure_id === id);
    const eventAt = (kind: string) => log.find((e) => e.kind === kind)!.at as string;
    const web = t.assets.find((a) => a.exposureId === id)!;
    expect(web.timeline).toMatchObject({ openedAt: eventAt("opened"), verifiedAt: eventAt("verified"), patchedAt: iso(20), state: "fixed", within14: "yes" });
    expect(web.timeline.timeToFixMs).toBe(Date.parse(eventAt("verified")) - Date.parse(iso(1)));
    expect(t.metrics).toMatchObject({ total: 2, fixed: 1, open: 1, within14: 1, late: 0, medianTimeToFixMs: 21 * 3_600_000, timeToAlertMs: Date.parse(iso(1)) - Date.parse("2026-12-12") });
    expect(t).toMatchObject({ slug: "big-one", name: "Big one", cves: ["CVE-2026-1111"] });
  });

  it("an accepted risk is counted as accepted, never as fixed", async () => {
    Object.assign(exposureOf("web_host"), { status: "risk_accepted", accepted_until: iso(500) });
    const [t] = await report({ now: at(20 * 24) });
    expect(t.metrics).toMatchObject({ accepted: 1, fixed: 0, within14: 0, late: 2 });
    expect(t.assets.find((a) => a.status === "risk_accepted")).toMatchObject({ acceptedUntil: iso(500), timeline: { within14: "no" } });
  });

  it("keeps to the period: not yet open, or closed before it, is left out", async () => {
    expect(await report({ period: { start: "2026-11-01", end: "2026-11-30" } })).toEqual([]);
    expect(await report({ period: { start: "2027-01-01", end: "2027-01-31" } })).toHaveLength(1);
    for (const kind of ["web_host", "service"]) Object.assign(exposureOf(kind), { status: "no_longer_seen", last_changed_at: iso(2) });
    expect(await report({ period: { start: "2027-01-01", end: "2027-01-31" } })).toEqual([]);
    expect(await report({ period: { start: "2026-12-01", end: "2026-12-31" } })).toHaveLength(1);
  });

  it("notes since when a check has been failing", async () => {
    exposureOf("web_host").check_error = { reason: "source_failed", note: null, at: iso(5) };
    const [t] = await report();
    expect(t.assets.map((a) => a.checkFailingSince).filter(Boolean)).toEqual([iso(5)]);
  });

  it("is empty before migration 092, and an error when a read fails", async () => {
    db.fail({ table: "threat_exposures", op: "select", message: "none", code: "42P01", once: true });
    expect(await loadThreatReport(db.client, "o1")).toEqual({ ok: true, threats: [] });
    for (const table of ["threat_exposures", "threats", "threat_assets", "threat_exposure_events"]) {
      db.fail({ table, op: "select", message: "boom", once: true });
      expect(await loadThreatReport(db.client, "o1")).toMatchObject({ ok: false });
    }
    expect(await loadThreatReport(db.client, "nobody")).toEqual({ ok: true, threats: [] });
  });
});
