// The I/O half of E-79: queueing rechecks, settling them when the worker
// finishes, the one-alert-per-account-per-CVE send, and the 6-hourly sweep.
import { beforeEach, describe, expect, it, vi } from "vitest";

const { sendEmailMock } = vi.hoisted(() => ({ sendEmailMock: vi.fn() }));
vi.mock("../email", async (orig) => ({ ...(await orig<typeof import("../email")>()), sendEmail: sendEmailMock }));

import { fakeSupabase, has, type FakeCall, type FakeResult } from "../kitWatch/testFixtures";
import type { KevAddition } from "../emergingThreats";
import { findRecheckForJob, queueKevRechecks, sendKevAlertIfReady, settleRecheckForJob, sweepKevRechecks, type SiteMatch } from "./service";

const NOW = new Date("2026-12-14T12:00:00Z");
const OWNER = "owner-1";
const SITE = "https://www.hebridescyber.co.uk";
const KEV: KevAddition = { cveId: "CVE-2099-1001", vendorProject: "OpenBSD", product: "OpenSSH", vulnerabilityName: "OpenSSH flaw", dateAdded: "2026-12-13", ransomware: true };

const siteMatch = (host = "shop.test", over: Partial<SiteMatch> = {}): SiteMatch => ({
  host,
  scanId: `scan-${host}`,
  scannedAt: "2026-12-10T03:00:00Z",
  kev: KEV,
  match: { cveId: KEV.cveId, tech: "svc:a:openbsd:openssh", product: "OpenSSH (port 22)", detectedVersion: "8.9p1", packagedBy: null, tier: "affected", reason: "version_in_range" },
  tech: "svc:a:openbsd:openssh",
  ranges: [{ source: "nvd", endExcluding: "9.8" }],
  ...over,
});

const ok = (data: unknown): FakeResult => ({ data, error: null });
const calls = (all: FakeCall[], table: string, op: FakeCall["op"]) => all.filter((c) => c.table === table && c.op === op);

beforeEach(() => {
  sendEmailMock.mockReset();
  sendEmailMock.mockResolvedValue({ ok: true });
});

describe("queueKevRechecks", () => {
  it("records the match with its ranges and queues one passive recheck for the host instead of alerting", async () => {
    const { client, calls: log } = fakeSupabase((c) => {
      if (c.table === "emerging_threat_alerts" && c.op === "upsert") return ok([{ id: "row-1", target_host: "shop.test", cve_id: KEV.cveId, notified_at: null, recheck_status: null, rechecked_at: null }]);
      if (c.table === "exposure_rechecks" && c.op === "select") return ok(null);
      if (c.table === "scans") return ok({ target_url: "https://shop.test/" });
      if (c.table === "scan_jobs" && c.op === "insert") return ok({ id: "job-1" });
      if (c.table === "exposure_rechecks" && c.op === "insert") return ok({ id: "rc-1" });
      return ok(null);
    });
    const out = await queueKevRechecks(client, OWNER, [siteMatch()], NOW);

    expect(out).toEqual({ queued: 1, recorded: 1, errors: [], migrationPending: false });
    expect(calls(log, "emerging_threat_alerts", "upsert")[0].values).toEqual([
      expect.objectContaining({ owner: OWNER, target_host: "shop.test", cve_id: KEV.cveId, match_tech: "svc:a:openbsd:openssh", match_reason: "version_in_range", match_ranges: [{ source: "nvd", endExcluding: "9.8" }] }),
    ]);
    expect(calls(log, "kev_alerts", "upsert")[0]).toMatchObject({
      values: [{ owner: OWNER, cve_id: KEV.cveId, vulnerability_name: "OpenSSH flaw", kev_date_added: "2026-12-13", ransomware: true }],
      options: { onConflict: "owner,cve_id", ignoreDuplicates: true },
    });
    expect(calls(log, "scan_jobs", "insert")[0].values).toEqual({ owner: OWNER, target_url: "https://shop.test/", scan_profile: "exposure" });
    expect(calls(log, "exposure_rechecks", "insert")[0].values).toEqual({ owner: OWNER, target_url: "https://shop.test/", target_host: "shop.test", reason: "kev", scan_job_id: "job-1" });
    const link = calls(log, "emerging_threat_alerts", "update")[0];
    expect(link.values).toEqual({ recheck_id: "rc-1", recheck_status: "queued" });
    expect(has(link, "in", "id", ["row-1"])).toBe(true);
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("queues nothing for a site the customer has put off limits, and doesn't call that an error", async () => {
    const { client, calls: log } = fakeSupabase((c) => {
      if (c.table === "assets") return ok({ ownership_mark: "excluded" });
      if (c.table === "emerging_threat_alerts" && c.op === "upsert")
        return ok((c.values as Array<{ cve_id: string }>).map((v, i) => ({ id: `row-${i}`, target_host: "shop.test", cve_id: v.cve_id, notified_at: null, recheck_status: null, rechecked_at: null })));
      if (c.table === "scans") return ok({ target_url: "https://shop.test/" });
      return ok(null);
    });
    const out = await queueKevRechecks(client, OWNER, [siteMatch()], NOW);
    expect(out).toMatchObject({ queued: 0, errors: [] });
    expect(calls(log, "scan_jobs", "insert")).toEqual([]);
  });

  it("queues one recheck per host however many CVEs matched it", async () => {
    const second = { ...KEV, cveId: "CVE-2099-1002" };
    const { client, calls: log } = fakeSupabase((c) => {
      if (c.table === "emerging_threat_alerts" && c.op === "upsert")
        return ok((c.values as Array<{ cve_id: string }>).map((v, i) => ({ id: `row-${i}`, target_host: "shop.test", cve_id: v.cve_id, notified_at: null, recheck_status: null, rechecked_at: null })));
      if (c.table === "scans") return ok({ target_url: "https://shop.test/" });
      if (c.op === "insert") return ok({ id: c.table === "scan_jobs" ? "job-1" : "rc-1" });
      return ok(null);
    });
    const out = await queueKevRechecks(client, OWNER, [siteMatch(), siteMatch("shop.test", { kev: second, match: { ...siteMatch().match, cveId: second.cveId } })], NOW);
    expect(out.queued).toBe(1);
    expect(calls(log, "scan_jobs", "insert")).toHaveLength(1);
    expect(has(calls(log, "emerging_threat_alerts", "update")[0], "in", "id", ["row-0", "row-1"])).toBe(true);
  });

  it("joins a recheck already queued for the host rather than queueing a second", async () => {
    const { client, calls: log } = fakeSupabase((c) => {
      if (c.table === "emerging_threat_alerts" && c.op === "upsert") return ok([{ id: "row-1", target_host: "shop.test", cve_id: KEV.cveId, notified_at: null, recheck_status: null, rechecked_at: null }]);
      if (c.table === "exposure_rechecks" && c.op === "select") return ok({ id: "rc-open" });
      return ok(null);
    });
    const out = await queueKevRechecks(client, OWNER, [siteMatch()], NOW);
    expect(out.queued).toBe(0);
    expect(calls(log, "scan_jobs", "insert")).toHaveLength(0);
    expect(calls(log, "emerging_threat_alerts", "update")[0].values).toEqual({ recheck_id: "rc-open", recheck_status: "queued" });
  });

  it("does not queue again for a match already in the recheck flow", async () => {
    const { client, calls: log } = fakeSupabase((c) => {
      if (c.table === "emerging_threat_alerts" && c.op === "upsert") return ok([{ id: "row-1", target_host: "shop.test", cve_id: KEV.cveId, notified_at: null, recheck_status: "confirmed", rechecked_at: "2026-12-14T06:00:00Z" }]);
      return ok(null);
    });
    const out = await queueKevRechecks(client, OWNER, [siteMatch()], NOW);
    expect(out).toMatchObject({ queued: 0, recorded: 1 });
    expect(calls(log, "exposure_rechecks", "select")).toHaveLength(0);
  });

  it("drops the spare job when an overlapping run queued the host first", async () => {
    let rcSelects = 0;
    const { client, calls: log } = fakeSupabase((c) => {
      if (c.table === "emerging_threat_alerts" && c.op === "upsert") return ok([{ id: "row-1", target_host: "shop.test", cve_id: KEV.cveId, notified_at: null, recheck_status: null, rechecked_at: null }]);
      if (c.table === "exposure_rechecks" && c.op === "select") return ok(rcSelects++ === 0 ? null : { id: "rc-other" });
      if (c.table === "scans") return ok({ target_url: "https://shop.test/" });
      if (c.table === "scan_jobs" && c.op === "insert") return ok({ id: "job-spare" });
      if (c.table === "exposure_rechecks" && c.op === "insert") return { data: null, error: { code: "23505", message: "duplicate key" } };
      return ok(null);
    });
    const out = await queueKevRechecks(client, OWNER, [siteMatch()], NOW);
    expect(out).toMatchObject({ queued: 0, errors: [] });
    expect(has(calls(log, "scan_jobs", "delete")[0], "eq", "id", "job-spare")).toBe(true);
    expect(calls(log, "emerging_threat_alerts", "update")[0].values).toEqual({ recheck_id: "rc-other", recheck_status: "queued" });
  });

  it("reports migrationPending (so the caller alerts the old way) before migration 098", async () => {
    const { client } = fakeSupabase(() => ({ data: null, error: { code: "PGRST204", message: "match_tech column missing" } }));
    expect(await queueKevRechecks(client, OWNER, [siteMatch()], NOW)).toMatchObject({ migrationPending: true, queued: 0 });
  });

  it("marks the host unverified when the scan it came from can't be found", async () => {
    const { client, calls: log } = fakeSupabase((c) => {
      if (c.table === "emerging_threat_alerts" && c.op === "upsert") return ok([{ id: "row-1", target_host: "shop.test", cve_id: KEV.cveId, notified_at: null, recheck_status: null, rechecked_at: null }]);
      return ok(null);
    });
    const out = await queueKevRechecks(client, OWNER, [siteMatch()], NOW);
    expect(out.errors).toEqual([`owner ${OWNER}: could not queue a recheck of shop.test: its scan has no target URL`]);
    expect(calls(log, "emerging_threat_alerts", "update")[0].values).toEqual({ recheck_status: "unverified", rechecked_at: NOW.toISOString() });
  });
});

// ---- Settling a recheck ---------------------------------------------------------------

const servicesResult = (version: string | null, status = "completed") => ({
  fingerprint: { status: "checked", technologies: [], riskySoftware: [] },
  extended: {
    networkExposure: {
      status,
      host: "shop.test",
      ports: [],
      serviceCves: { status: "checked", indexedThrough: null, services: version ? [{ port: 22, protocol: "tcp", service: "ssh", product: "OpenSSH", version, cpe: `cpe:/a:openbsd:openssh:${version}`, packagedBy: null, state: "checked", matches: [], undetermined: [], eol: { state: "not_tracked" } }] : [] },
    },
  },
});

const ledgerRow = (over: Record<string, unknown> = {}) => ({
  id: "row-1",
  cve_id: KEV.cveId,
  target_host: "shop.test",
  match_tech: "svc:a:openbsd:openssh",
  match_ranges: [{ source: "nvd", endExcluding: "9.8" }],
  ...over,
});

function settleClient(opts: { job?: Record<string, unknown> | null; results?: unknown; alertRows?: Array<Record<string, unknown>>; claim?: unknown[] }) {
  return fakeSupabase((c) => {
    if (c.table === "exposure_rechecks" && c.op === "select") return ok({ id: "rc-1", owner: OWNER, target_host: "shop.test", status: "queued", reason: "kev", scan_job_id: "job-1" });
    if (c.table === "scan_jobs") return ok(opts.job === undefined ? { status: "completed", scan_id: "scan-new", last_error: null } : opts.job);
    if (c.table === "version_reads") return ok(opts.results === undefined ? [] : [{ scan_id: "scan-new", evidence: opts.results }]);
    if (c.table === "emerging_threat_alerts" && c.op === "select") {
      if (has(c, "eq", "recheck_id")) return ok([ledgerRow()]);
      return ok(opts.alertRows ?? []);
    }
    if (c.table === "kev_alerts" && c.op === "update" && (c.values as Record<string, unknown>).claimed_at && !has(c, "eq", "id"))
      return ok(opts.claim ?? [{ id: "ka-1", vulnerability_name: "OpenSSH flaw", kev_date_added: "2026-12-13", ransomware: true }]);
    if (c.table === "subscriptions") return ok({ owner: OWNER, plan: "pro", status: "active", slack_webhook_url: null, ms_teams_webhook_url: null });
    if (c.table === "users") return ok({ email: "owner@shop.test", is_admin: false });
    return ok(null);
  });
}

const confirmedRow = { id: "row-1", target_host: "shop.test", recheck_status: "confirmed", confidence: "affected", match_reason: "version_in_range", product: "OpenSSH (port 22)", detected_version: "8.9p1", scan_id: "scan-new", rechecked_at: NOW.toISOString(), matched_at: "2026-12-14T06:00:00Z" };

describe("settleRecheckForJob", () => {
  it("does nothing for a job that is not a recheck", async () => {
    const { client } = fakeSupabase(() => ok(null));
    expect(await settleRecheckForJob(client, "job-x", { now: NOW, siteUrl: SITE })).toBeNull();
  });

  it("leaves the recheck open for the sweep when its result can't be read", async () => {
    const errors = vi.spyOn(console, "error").mockImplementation(() => {});
    const { client, calls: log } = fakeSupabase((c) => {
      if (c.table === "exposure_rechecks") return ok({ id: "rc-1", owner: OWNER, target_host: "shop.test", status: "queued", reason: "kev", scan_job_id: "job-1" });
      if (c.table === "scan_jobs") return ok({ status: "completed", scan_id: "scan-new", last_error: null });
      if (c.table === "version_reads") return { data: null, error: { message: "timeout" } };
      return ok(null);
    });
    expect(await settleRecheckForJob(client, "job-1", { now: NOW, siteUrl: SITE })).toBeNull();
    expect(calls(log, "exposure_rechecks", "update")).toEqual([]);
    expect(sendEmailMock).not.toHaveBeenCalled();
    expect(errors).toHaveBeenCalledWith(expect.stringContaining("could not read its result: timeout"));
    errors.mockRestore();
  });

  it("leaves the recheck open when its job can't be read: that isn't a job that failed", async () => {
    vi.spyOn(console, "error").mockImplementationOnce(() => {});
    const { client, calls: log } = fakeSupabase((c) => {
      if (c.table === "exposure_rechecks") return ok({ id: "rc-1", owner: OWNER, target_host: "shop.test", status: "queued", reason: "kev", scan_job_id: "job-1" });
      if (c.table === "scan_jobs") return { data: null, error: { message: "timeout" } };
      if (c.table === "emerging_threat_alerts") return ok([confirmedRow]);
      return ok(null);
    });
    expect(await settleRecheckForJob(client, "job-1", { now: NOW, siteUrl: SITE })).toBeNull();
    expect(calls(log, "exposure_rechecks", "update")).toEqual([]);
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("confirms a host still running the affected version and sends the one alert", async () => {
    const { client, calls: log } = settleClient({ results: servicesResult("8.9p1"), alertRows: [confirmedRow] });
    const out = await settleRecheckForJob(client, "job-1", { now: NOW, siteUrl: SITE });

    expect(out).toMatchObject({ recheckId: "rc-1", confirmed: 1, cleared: 0, unverified: 0, alertsSent: 1, errors: [] });
    const rowUpdate = calls(log, "emerging_threat_alerts", "update").find((c) => has(c, "eq", "id", "row-1") && (c.values as Record<string, unknown>).recheck_status);
    expect(rowUpdate!.values).toMatchObject({ recheck_status: "confirmed", confidence: "affected", detected_version: "8.9p1", scan_id: "scan-new", rechecked_at: NOW.toISOString() });
    expect(calls(log, "exposure_rechecks", "update")[0].values).toMatchObject({ status: "completed", scan_id: "scan-new", completed_at: NOW.toISOString() });

    expect(sendEmailMock).toHaveBeenCalledTimes(1);
    const email = sendEmailMock.mock.calls[0][0];
    expect(email.to).toBe("owner@shop.test");
    expect(email.subject).toContain("CVE-2099-1001");
    expect(email.html).toContain("We rechecked");
    // The send is claimed first, then stamped on both ledgers.
    const stamps = calls(log, "kev_alerts", "update").map((c) => c.values as Record<string, unknown>);
    expect(stamps[0]).toHaveProperty("claimed_at");
    expect(stamps.some((v) => v.notified_at === NOW.toISOString())).toBe(true);
    expect(calls(log, "emerging_threat_alerts", "update").some((c) => (c.values as Record<string, unknown>).notified_at === NOW.toISOString() && has(c, "in", "id", ["row-1"]))).toBe(true);
  });

  it("clears a host that was patched in time and sends nothing", async () => {
    const { client, calls: log } = settleClient({ results: servicesResult("9.8p1"), alertRows: [{ ...confirmedRow, recheck_status: "cleared" }] });
    const out = await settleRecheckForJob(client, "job-1", { now: NOW, siteUrl: SITE });
    expect(out).toMatchObject({ confirmed: 0, cleared: 1, alertsSent: 0 });
    const rowUpdate = calls(log, "emerging_threat_alerts", "update").find((c) => has(c, "eq", "id", "row-1"));
    expect(rowUpdate!.values).toMatchObject({ recheck_status: "cleared", cleared_at: NOW.toISOString() });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("never calls a failed recheck clean: the host is unverified and the alert still goes", async () => {
    const { client, calls: log } = settleClient({ job: { status: "failed", scan_id: null, last_error: "Domain ownership verification is no longer on file for this target." }, alertRows: [{ ...confirmedRow, recheck_status: "unverified" }] });
    const out = await settleRecheckForJob(client, "job-1", { now: NOW, siteUrl: SITE });
    expect(out).toMatchObject({ unverified: 1, alertsSent: 1 });
    expect(calls(log, "exposure_rechecks", "update")[0].values).toMatchObject({ status: "failed", note: "Domain ownership verification is no longer on file for this target." });
    expect(sendEmailMock.mock.calls[0][0].html).toContain("couldn't recheck");
  });

  it("is unverified when the recheck's port check did not run", async () => {
    const { client } = settleClient({ results: servicesResult(null, "error"), alertRows: [{ ...confirmedRow, recheck_status: "unverified" }] });
    expect(await settleRecheckForJob(client, "job-1", { now: NOW, siteUrl: SITE })).toMatchObject({ unverified: 1 });
  });

  it("leaves a recheck whose job is still queued or running for later", async () => {
    const { client, calls: log } = settleClient({ job: { status: "running", scan_id: "scan-new", last_error: null } });
    expect(await settleRecheckForJob(client, "job-1", { now: NOW, siteUrl: SITE })).toBeNull();
    expect(calls(log, "exposure_rechecks", "update")).toHaveLength(0);
  });
});

describe("sendKevAlertIfReady (one alert per account per CVE)", () => {
  it("does not send when another sender already claimed or sent it", async () => {
    const { client } = settleClient({ alertRows: [confirmedRow], claim: [] });
    expect(await sendKevAlertIfReady(client, OWNER, KEV.cveId, { now: NOW, siteUrl: SITE })).toMatchObject({ outcome: "already_claimed" });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("waits for the account's other hosts to finish their rechecks, then names them all in one alert", async () => {
    const waiting = settleClient({ alertRows: [confirmedRow, { ...confirmedRow, id: "row-2", target_host: "api.test", recheck_status: "queued" }] });
    expect(await sendKevAlertIfReady(waiting.client, OWNER, KEV.cveId, { now: NOW, siteUrl: SITE })).toMatchObject({ outcome: "waiting" });
    expect(sendEmailMock).not.toHaveBeenCalled();

    const ready = settleClient({ alertRows: [confirmedRow, { ...confirmedRow, id: "row-2", target_host: "api.test", recheck_status: "unverified" }] });
    expect(await sendKevAlertIfReady(ready.client, OWNER, KEV.cveId, { now: NOW, siteUrl: SITE })).toMatchObject({ outcome: "sent" });
    expect(sendEmailMock).toHaveBeenCalledTimes(1);
    const html = sendEmailMock.mock.calls[0][0].html as string;
    expect(html).toContain("shop.test");
    expect(html).toContain("api.test");
    const claim = calls(ready.calls, "kev_alerts", "update")[0];
    expect(claim.values).toMatchObject({ hosts: ["shop.test", "api.test"] });
    expect(has(claim, "is", "notified_at", null) && has(claim, "is", "claimed_at", null)).toBe(true);
  });

  it("releases the claim when nothing was delivered, so the sweep retries", async () => {
    sendEmailMock.mockResolvedValue({ ok: false, error: "smtp down" });
    const { client, calls: log } = settleClient({ alertRows: [confirmedRow] });
    const out = await sendKevAlertIfReady(client, OWNER, KEV.cveId, { now: NOW, siteUrl: SITE });
    expect(out.outcome).toBe("failed");
    const release = calls(log, "kev_alerts", "update").find((c) => has(c, "eq", "id", "ka-1"));
    expect(release!.values).toEqual({ claimed_at: null });
  });
});

describe("findRecheckForJob", () => {
  it("returns the recheck tied to a scan job, or null", async () => {
    const found = fakeSupabase(() => ok({ id: "rc-1", reason: "kev" }));
    expect(await findRecheckForJob(found.client, "job-1")).toEqual({ id: "rc-1", reason: "kev" });
    expect(has(found.calls[0], "eq", "scan_job_id", "job-1")).toBe(true);
    const missing = fakeSupabase(() => ({ data: null, error: { code: "42P01", message: "no table" } }));
    expect(await findRecheckForJob(missing.client, "job-1")).toBeNull();
    expect(await findRecheckForJob(fakeSupabase(() => ok(null)).client, "job-1")).toBeNull();
  });
});

describe("sweepKevRechecks", () => {
  it("settles finished jobs, alerts on overdue ones from the last scan, and retries unsent alerts", async () => {
    const queued = [
      { id: "rc-done", owner: OWNER, target_host: "shop.test", scan_job_id: "job-done", requested_at: "2026-12-14T11:00:00Z", reason: "kev", status: "queued" },
      { id: "rc-late", owner: OWNER, target_host: "slow.test", scan_job_id: "job-late", requested_at: "2026-12-13T20:00:00Z", reason: "kev", status: "queued" },
    ];
    const { client, calls: log } = fakeSupabase((c) => {
      if (c.table === "exposure_rechecks" && c.op === "select") {
        if (has(c, "eq", "scan_job_id", "job-done")) return ok(queued[0]);
        if (has(c, "eq", "scan_job_id", "job-late")) return ok(queued[1]);
        return ok(queued);
      }
      if (c.table === "scan_jobs") return ok(has(c, "eq", "id", "job-done") ? { status: "completed", scan_id: "scan-new", last_error: null } : { status: "pending", scan_id: null, last_error: null });
      if (c.table === "version_reads") return ok([{ scan_id: "scan-new", evidence: servicesResult("9.8p1") }]);
      if (c.table === "emerging_threat_alerts" && c.op === "select") return ok(has(c, "eq", "recheck_id") ? [ledgerRow()] : []);
      if (c.table === "kev_alerts" && c.op === "select") return ok([]);
      return ok(null);
    });
    const out = await sweepKevRechecks(client, { now: NOW, siteUrl: SITE });
    expect(out).toMatchObject({ settled: 1, overdue: 1, errors: [] });
    const late = calls(log, "exposure_rechecks", "update").find((c) => has(c, "eq", "id", "rc-late"));
    expect(late!.values).toMatchObject({ status: "failed", note: "Not rechecked within 12 hours: alerting on the last scan." });
    // Stale claims (a sender that died mid-send) are released.
    expect(calls(log, "kev_alerts", "update").some((c) => (c.values as Record<string, unknown>).claimed_at === null && has(c, "lt", "claimed_at"))).toBe(true);
  });

  it("is a quiet no-op before migration 098", async () => {
    const { client } = fakeSupabase(() => ({ data: null, error: { code: "42P01", message: "relation does not exist" } }));
    expect(await sweepKevRechecks(client, { now: NOW, siteUrl: SITE })).toMatchObject({ migrationPending: true, errors: [] });
  });
});

// ---- Failure paths: every database error is reported, never swallowed -----------------

const fail = (message: string, code?: string): FakeResult => ({ data: null, error: { code, message } });
const savedRow = { id: "row-1", target_host: "shop.test", cve_id: KEV.cveId, notified_at: null, recheck_status: null, rechecked_at: null };

describe("failure paths", () => {
  it("reports a ledger write that fails for any reason other than the missing migration", async () => {
    const { client, calls: log } = fakeSupabase((c) => (c.table === "emerging_threat_alerts" ? fail("disk full") : ok(null)));
    const out = await queueKevRechecks(client, OWNER, [siteMatch()], NOW);
    expect(out).toEqual({ queued: 0, recorded: 0, errors: [`owner ${OWNER}: could not record matches: disk full`], migrationPending: false });
    expect(calls(log, "scan_jobs", "insert")).toHaveLength(0);
    expect(await queueKevRechecks(client, OWNER, [], NOW)).toEqual({ queued: 0, recorded: 0, errors: [], migrationPending: false });
  });

  it("still queues the recheck when the KEV ledger or the link write fails, and says so", async () => {
    const { client } = fakeSupabase((c) => {
      if (c.table === "emerging_threat_alerts" && c.op === "upsert") return ok([savedRow]);
      if (c.table === "emerging_threat_alerts" && c.op === "update") return fail("timeout");
      if (c.table === "kev_alerts") return fail("timeout");
      if (c.table === "scans") return ok({ target_url: "https://shop.test/" });
      if (c.op === "insert") return ok({ id: c.table === "scan_jobs" ? "job-1" : "rc-1" });
      return ok(null);
    });
    const out = await queueKevRechecks(client, OWNER, [siteMatch()], NOW);
    expect(out.queued).toBe(1);
    expect(out.errors).toEqual([
      `owner ${OWNER}: could not record the KEV alert ledger: timeout`,
      `owner ${OWNER}: queued a recheck of shop.test but could not link it: timeout`,
    ]);
  });

  it("marks the host unverified when the scan job or the recheck can't be written, and drops the spare job", async () => {
    const jobFails = fakeSupabase((c) => {
      if (c.table === "emerging_threat_alerts" && c.op === "upsert") return ok([savedRow]);
      if (c.table === "scans") return ok({ target_url: "https://shop.test/" });
      if (c.table === "scan_jobs" && c.op === "insert") return fail("queue full");
      return ok(null);
    });
    expect((await queueKevRechecks(jobFails.client, OWNER, [siteMatch()], NOW)).errors).toEqual([`owner ${OWNER}: could not queue a recheck of shop.test: could not queue the scan job: queue full`]);

    const recheckFails = fakeSupabase((c) => {
      if (c.table === "emerging_threat_alerts" && c.op === "upsert") return ok([savedRow]);
      if (c.table === "scans") return ok({ target_url: "https://shop.test/" });
      if (c.table === "scan_jobs" && c.op === "insert") return ok({ id: "job-1" });
      if (c.table === "exposure_rechecks" && c.op === "insert") return fail("check violation", "23514");
      return ok(null);
    });
    const out = await queueKevRechecks(recheckFails.client, OWNER, [siteMatch()], NOW);
    expect(out.errors).toEqual([`owner ${OWNER}: could not queue a recheck of shop.test: could not record the recheck: check violation`]);
    expect(has(calls(recheckFails.calls, "scan_jobs", "delete")[0], "eq", "id", "job-1")).toBe(true);
    expect(calls(recheckFails.calls, "emerging_threat_alerts", "update")[0].values).toMatchObject({ recheck_status: "unverified" });
  });

  it("treats a vanished scan job as a recheck that did not run", async () => {
    const { client, calls: log } = settleClient({ job: null, alertRows: [{ ...confirmedRow, recheck_status: "unverified" }] });
    expect(await settleRecheckForJob(client, "job-1", { now: NOW, siteUrl: SITE })).toMatchObject({ unverified: 1 });
    expect(calls(log, "exposure_rechecks", "update")[0].values).toMatchObject({ status: "failed", note: "the recheck scan did not run" });
  });

  it("reports a settle whose reads or writes fail", async () => {
    const readFails = fakeSupabase((c) => {
      if (c.table === "exposure_rechecks" && c.op === "select") return ok({ id: "rc-1", owner: OWNER, target_host: "shop.test", status: "queued", reason: "kev", scan_job_id: "job-1" });
      if (c.table === "scan_jobs") return ok({ status: "completed", scan_id: "scan-new", last_error: null });
      if (c.table === "emerging_threat_alerts") return fail("timeout");
      return ok(null);
    });
    expect((await settleRecheckForJob(readFails.client, "job-1", { now: NOW, siteUrl: SITE }))?.errors).toEqual(["recheck rc-1: could not read its matches: timeout"]);

    const writesFail = fakeSupabase((c) => {
      if (c.table === "exposure_rechecks" && c.op === "select") return ok({ id: "rc-1", owner: OWNER, target_host: "shop.test", status: "queued", reason: "threat_check", scan_job_id: "job-1" });
      if (c.table === "scan_jobs") return ok({ status: "completed", scan_id: "scan-new", last_error: null });
      if (c.table === "version_reads") return ok([{ scan_id: "scan-new", evidence: servicesResult("8.9p1") }]);
      if (c.table === "emerging_threat_alerts" && c.op === "select") return ok([ledgerRow({ match_tech: null, match_ranges: null })]);
      if (c.op === "update") return fail("timeout");
      return ok(null);
    });
    const out = await settleRecheckForJob(writesFail.client, "job-1", { now: NOW, siteUrl: SITE });
    // No stored ranges: never cleared on guesswork. A threat_check recheck sends no KEV alert.
    expect(out).toMatchObject({ unverified: 1, alertsSent: 0 });
    expect(out?.errors).toEqual([`recheck rc-1: could not record the verdict for ${KEV.cveId}: timeout`, "recheck rc-1: could not mark it settled: timeout"]);
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("reports a send whose read or claim fails, and sends nothing once every host is cleared", async () => {
    const readFails = fakeSupabase(() => fail("timeout"));
    expect(await sendKevAlertIfReady(readFails.client, OWNER, KEV.cveId, { now: NOW, siteUrl: SITE })).toEqual({ outcome: "failed", errors: [`owner ${OWNER}: could not read ${KEV.cveId} matches: timeout`] });

    const claimFails = fakeSupabase((c) => {
      if (c.table === "emerging_threat_alerts") return ok([confirmedRow]);
      if (c.table === "kev_alerts" && c.op === "update") return fail("timeout");
      return ok(null);
    });
    expect(await sendKevAlertIfReady(claimFails.client, OWNER, KEV.cveId, { now: NOW, siteUrl: SITE })).toEqual({ outcome: "failed", errors: [`owner ${OWNER}: could not claim the ${KEV.cveId} alert: timeout`] });

    const cleared = settleClient({ alertRows: [{ ...confirmedRow, recheck_status: "cleared" }] });
    expect(await sendKevAlertIfReady(cleared.client, OWNER, KEV.cveId, { now: NOW, siteUrl: SITE })).toEqual({ outcome: "not_needed", errors: [] });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("says so when a delivered alert can't be stamped as sent", async () => {
    const { client } = fakeSupabase((c) => {
      if (c.table === "kev_alerts" && c.op === "update" && (c.values as Record<string, unknown>).notified_at) return fail("timeout");
      let answer: FakeResult = ok(null);
      if (c.table === "emerging_threat_alerts" && c.op === "select") answer = ok([{ ...confirmedRow, recheck_status: "unverified", rechecked_at: null }]);
      if (c.table === "kev_alerts" && c.op === "update") answer = ok([{ id: "ka-1", vulnerability_name: null, kev_date_added: null, ransomware: null }]);
      if (c.table === "subscriptions") answer = ok({ owner: OWNER, plan: "pro", status: "active", slack_webhook_url: null, ms_teams_webhook_url: null });
      if (c.table === "users") answer = ok({ email: "owner@shop.test", is_admin: false });
      return answer;
    });
    const out = await sendKevAlertIfReady(client, OWNER, KEV.cveId, { now: NOW, siteUrl: SITE });
    expect(out).toEqual({ outcome: "sent", errors: [`owner ${OWNER}: ${KEV.cveId} alert delivered but could not be marked as sent: timeout`] });
    // No CISA details on file: the alert still goes, dated today.
    expect(sendEmailMock.mock.calls[0][0].html).toContain("couldn't recheck");
  });

  it("sweeps a recheck whose job was removed, retries unsent alerts, and reports read failures", async () => {
    const orphan = { id: "rc-orphan", owner: OWNER, target_host: "shop.test", scan_job_id: null, requested_at: "2026-12-14T11:00:00Z", reason: "kev", status: "queued" };
    const { client, calls: log } = fakeSupabase((c) => {
      if (c.table === "exposure_rechecks" && c.op === "select") return ok([orphan]);
      if (c.table === "emerging_threat_alerts" && c.op === "select") return ok(has(c, "eq", "recheck_id") ? [ledgerRow()] : [{ ...confirmedRow, recheck_status: "unverified" }]);
      if (c.table === "kev_alerts" && c.op === "select") return ok([{ owner: OWNER, cve_id: "CVE-2099-2002" }]);
      if (c.table === "kev_alerts" && c.op === "update" && (c.values as Record<string, unknown>).hosts) return ok([]);
      return ok(null);
    });
    const out = await sweepKevRechecks(client, { now: NOW, siteUrl: SITE });
    expect(out).toMatchObject({ settled: 0, overdue: 1, errors: [] });
    expect(calls(log, "exposure_rechecks", "update")[0].values).toMatchObject({ status: "failed", note: "Its scan job was removed: alerting on the last scan." });
    // The unsent alert from an earlier run is retried (here another sender holds it).
    expect(calls(log, "kev_alerts", "update").some((c) => has(c, "eq", "cve_id", "CVE-2099-2002"))).toBe(true);

    const readFails = fakeSupabase(() => fail("timeout"));
    expect(await sweepKevRechecks(readFails.client, { now: NOW, siteUrl: SITE })).toMatchObject({ migrationPending: false, errors: ["could not read queued rechecks: timeout"] });

    const unsentFails = fakeSupabase((c) => (c.table === "kev_alerts" && c.op === "select" ? fail("timeout") : ok([])));
    expect((await sweepKevRechecks(unsentFails.client, { now: NOW, siteUrl: SITE })).errors).toEqual(["could not read unsent KEV alerts: timeout"]);
  });
});
