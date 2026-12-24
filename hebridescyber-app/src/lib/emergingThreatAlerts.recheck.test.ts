// E-79 in the 6-hourly emerging-threat run: a KEV addition that matches a
// customer's stored service version queues a same-day recheck instead of
// alerting on the old scan.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { sendEmailMock } = vi.hoisted(() => ({ sendEmailMock: vi.fn() }));
vi.mock("./email", async (orig) => ({ ...(await orig<typeof import("./email")>()), sendEmail: sendEmailMock }));

import { runEmergingThreatCheck } from "./emergingThreatAlerts";
import { KEV_FEED_URL, resetThreatIntelCache } from "./scanners/threatIntel";
import { fakeSupabase, has, type FakeCall, type FakeResult } from "./kitWatch/testFixtures";

const NOW = new Date("2026-12-14T12:00:00Z");
const OWNER = "owner-svc";
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

const OPENSSH_NVD = {
  id: "CVE-2099-2001",
  configurations: [{ nodes: [{ operator: "OR", cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", versionEndExcluding: "9.8" }] }] }],
};

const scanResults = (version: string) => ({
  scan_id: "scan-1",
  results: {
    fingerprint: { status: "checked", technologies: [], riskySoftware: [] },
    extended: {
      networkExposure: {
        status: "completed",
        host: "shop.test",
        ports: [],
        serviceCves: {
          status: "checked",
          indexedThrough: null,
          services: [{ port: 22, protocol: "tcp", service: "ssh", product: "OpenSSH", version, cpe: `cpe:/a:openbsd:openssh:${version}`, packagedBy: null, state: "checked", matches: [], undetermined: [], eol: { state: "not_tracked" } }],
        },
      },
    },
  },
});

function client(version: string, extra: (c: FakeCall) => FakeResult | null = () => null) {
  return fakeSupabase((c) => {
    const e = extra(c);
    if (e) return e;
    if (c.table === "subscriptions") return { data: has(c, "in", "owner") ? [] : [{ id: "sub-1", owner: OWNER, plan: "pro", status: "active", slack_webhook_url: null, ms_teams_webhook_url: null }] };
    if (c.table === "users") return c.columns === "id" ? { data: [] } : { data: { email: "owner@shop.test" } };
    if (c.table === "scans") return c.op === "select" && c.columns === "target_url" ? { data: { target_url: "https://shop.test/" } } : { data: [{ id: "scan-1", target_url: "https://shop.test/", created_at: "2026-12-12T03:00:00Z" }] };
    if (c.table === "scan_results") return { data: [scanResults(version)] };
    if (c.table === "kit_items") return { data: [] };
    if (c.table === "emerging_threat_alerts" && c.op === "upsert")
      return { data: (c.values as Array<{ target_host: string; cve_id: string }>).map((v) => ({ id: "row-1", target_host: v.target_host, cve_id: v.cve_id, notified_at: null, recheck_status: null, rechecked_at: null })) };
    if (c.table === "scan_jobs" && c.op === "insert") return { data: { id: "job-1" } };
    if (c.table === "exposure_rechecks" && c.op === "insert") return { data: { id: "rc-1" } };
    return {};
  });
}

beforeEach(() => {
  resetThreatIntelCache();
  sendEmailMock.mockReset();
  sendEmailMock.mockResolvedValue({ ok: true });
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL) => {
      const url = String(input);
      if (url === KEV_FEED_URL) return json({ vulnerabilities: [{ cveID: "CVE-2099-2001", vendorProject: "OpenBSD", product: "OpenSSH", vulnerabilityName: "OpenSSH flaw", dateAdded: "2026-12-13" }] });
      if (url.startsWith("https://services.nvd.nist.gov/")) return json({ vulnerabilities: [{ cve: OPENSSH_NVD }] });
      if (url.startsWith("https://api.osv.dev/")) return new Response("", { status: 404 });
      throw new Error(`unexpected fetch ${url}`);
    })
  );
});
afterEach(() => {
  vi.unstubAllGlobals();
  resetThreatIntelCache();
});

describe("runEmergingThreatCheck with E-79 rechecks", () => {
  it("matches a stored service version and queues a scoped recheck instead of alerting", async () => {
    const { client: db, calls } = client("8.9p1");
    const summary = await runEmergingThreatCheck(db, { now: NOW, sleep: () => Promise.resolve() });

    expect(summary).toMatchObject({ hostsChecked: 1, rechecksQueued: 1, notified: 0, errors: [] });
    expect(summary.matches[0]).toMatchObject({ host: "shop.test", ownerId: OWNER, match: { product: "OpenSSH (port 22)", detectedVersion: "8.9p1", tier: "affected" } });
    expect(calls.find((c) => c.table === "scan_jobs" && c.op === "insert")!.values).toEqual({ owner: OWNER, target_url: "https://shop.test/", scan_profile: "exposure" });
    expect(sendEmailMock).not.toHaveBeenCalled();
  });

  it("queues nothing for a patched service", async () => {
    const { client: db, calls } = client("9.8p1");
    const summary = await runEmergingThreatCheck(db, { now: NOW, sleep: () => Promise.resolve() });
    expect(summary).toMatchObject({ matches: [], rechecksQueued: 0 });
    expect(calls.some((c) => c.table === "scan_jobs")).toBe(false);
  });

  it("dry run: reports the match and queues nothing", async () => {
    const { client: db, calls } = client("8.9p1");
    const summary = await runEmergingThreatCheck(db, { now: NOW, sleep: () => Promise.resolve(), dryRun: true });
    expect(summary.matches).toHaveLength(1);
    expect(calls.some((c) => c.op !== "select")).toBe(false);
  });

  it("alerts at once, the old way, before migration 098", async () => {
    let upserts = 0;
    const { client: db } = client("8.9p1", (c) => {
      if (c.table !== "emerging_threat_alerts" || c.op !== "upsert") return null;
      // The recheck columns are missing; the plain ledger write still works.
      if (upserts++ === 0) return { error: { code: "PGRST204", message: "Could not find the 'match_tech' column" } };
      return { data: [{ id: "row-1", target_host: "shop.test", cve_id: "CVE-2099-2001", notified_at: null }] };
    });
    const summary = await runEmergingThreatCheck(db, { now: NOW, sleep: () => Promise.resolve() });
    expect(summary).toMatchObject({ rechecksQueued: 0, notified: 1, errors: [] });
    expect(sendEmailMock).toHaveBeenCalledTimes(1);
  });
});
