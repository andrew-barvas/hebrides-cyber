// A recheck reads versions and nothing else. These tests answer every request
// from a fake site, so the requests themselves are what is asserted.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const { nmapMock, exposureMock } = vi.hoisted(() => ({ nmapMock: vi.fn(), exposureMock: vi.fn() }));
vi.mock("../worker/tools/nmap", () => ({ runNmap: nmapMock }));
vi.mock("../worker/tools/networkExposure", () => ({ runNetworkExposure: exposureMock }));
vi.mock("./objectStore", async (orig) => ({ ...(await orig<typeof import("./objectStore")>()), cveIndexObjectStore: vi.fn(async () => null) }));
vi.mock("./scanners/retireJs", async (orig) => ({ ...(await orig<typeof import("./scanners/retireJs")>()), loadRetireRepository: vi.fn(async () => null) }));

import { recheckScanConfig as kevConfig } from "./kevRecheck/plan";
import { recheckVerdict } from "./kevRecheck/match";
import { recheckScanConfig } from "./threatWatch/safeChecks";
import { unreadReason } from "./threatWatch/recheck";
import { memoryDb } from "./threatWatch/testDb";
import { executeVersionRecheck } from "./versionRecheck";

const SITE = "https://shop.test/";
const WEB = recheckScanConfig(["builtin.web-version"]);
const SERVICE = recheckScanConfig(["builtin.service-version"]);
const DRUPAL = '<html><head><meta name="generator" content="Drupal 10 (https://www.drupal.org)"><script src="/js/jquery-3.4.1.min.js"></script><script>Drupal.settings = {}</script></head></html>';

type Sent = { method: string; path: string };
/** Requests to the customer's site. Vulnerability lookups go to OSV.dev and aren't. */
let sent: Sent[];
/** The fake site: path to page, or an error status. Anything else is a 404. */
function site(pages: Record<string, string | number>) {
  vi.stubGlobal("fetch", vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === "object" && "url" in input ? input.url : String(input));
    if (url.hostname !== "shop.test") return new Response("{}", { status: 200 });
    sent.push({ method: init?.method ?? "GET", path: url.pathname });
    const page = pages[url.pathname];
    const res =
      page === undefined ? new Response("not found", { status: 404 })
      : typeof page === "number" ? new Response("error", { status: page })
      : new Response(page, { status: 200, headers: { "content-type": "text/html", server: "nginx/1.24.0" } });
    // A real response knows its URL; without it the login check gives up before sending anything.
    Object.defineProperty(res, "url", { value: url.href });
    return res;
  }));
}
const db = (tables: Record<string, Array<Record<string, unknown>>> = {}) =>
  memoryDb({ scans: [{ id: "s1", owner: "o1", target_url: SITE, status: "running" }], version_reads: [], tool_kill_switches: [], audit_logs: [], ...tables });
const evidence = (d: ReturnType<typeof db>) => d.rows("version_reads")[0]?.evidence as never;

beforeEach(() => {
  sent = [];
  nmapMock.mockReset();
  nmapMock.mockResolvedValue({ status: "completed", host: "shop.test", ports: [] });
  exposureMock.mockReset();
  exposureMock.mockResolvedValue({ status: "completed", host: "shop.test", ports: [] });
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("executeVersionRecheck", () => {
  it("only reads pages that show a version: no login, no POST, no probe for exposed files", async () => {
    site({ "/": DRUPAL, "/CHANGELOG.txt": "Drupal 10.2.3, 2024-02-07", "/js/jquery-3.4.1.min.js": "/* jQuery v3.4.1 */", "/login": "<form>", "/user/login": "<form>" });
    expect(await executeVersionRecheck(db().client, "s1", "o1", SITE, WEB)).toEqual({ ok: true });
    expect(sent.length).toBeGreaterThan(0);
    expect(sent.filter((r) => r.method !== "GET")).toEqual([]);
    expect([...new Set(sent.map((r) => r.path))].sort()).toEqual(["/", "/CHANGELOG.txt", "/core/CHANGELOG.txt"]);
  });

  it("reads Joomla's version from its manifest and nothing else", async () => {
    site({ "/": '<meta name="generator" content="Joomla! - Open Source Content Management">', "/administrator/manifests/files/joomla.xml": "<version>5.0.2</version>" });
    const d = db();
    await executeVersionRecheck(d.client, "s1", "o1", SITE, WEB);
    expect([...new Set(sent.map((r) => r.path))].sort()).toEqual(["/", "/administrator/manifests/files/joomla.xml"]);
    expect(evidence(d)).toMatchObject({ webapp: { status: "checked", joomla: { version: "5.0.2" } } });
  });

  it("stores what it read apart from scan results, with no score or findings", async () => {
    site({ "/": DRUPAL, "/CHANGELOG.txt": "Drupal 10.2.3, 2024-02-07" });
    const d = db();
    await executeVersionRecheck(d.client, "s1", "o1", SITE, WEB);
    expect(d.rows("scan_results")).toEqual([]);
    expect(d.rows("version_reads")).toHaveLength(1);
    expect(d.rows("version_reads")[0]).toMatchObject({ scan_id: "s1", owner: "o1", evidence: { fingerprint: { status: "checked" }, webapp: { status: "checked", drupal: { version: "10.2.3" }, jsLibraries: [{ name: "jQuery", version: "3.4.1" }] } } });
    expect(evidence(d)).not.toHaveProperty("findings");
    expect(d.rows("scans")[0]).toMatchObject({ status: "rechecked" });
    expect(d.rows("scans")[0].completed_at).toBeTruthy();
    expect(d.rows("audit_logs").map((a) => a.action)).toEqual(["scan.rechecked"]);
  });

  it("runs the port tools only when the recheck needs them", async () => {
    site({ "/": DRUPAL });
    await executeVersionRecheck(db().client, "s1", "o1", SITE, WEB);
    expect(nmapMock).not.toHaveBeenCalled();
    expect(exposureMock).not.toHaveBeenCalled();
    for (const config of [SERVICE, kevConfig()]) {
      const d = db();
      await executeVersionRecheck(d.client, "s1", "o1", SITE, config);
      expect(evidence(d)).toMatchObject({ extended: { nmap: { status: "completed" }, networkExposure: { status: "completed" } } });
    }
  });

  // networkExposure.test.ts checks which tools versionsOnly leaves out.
  it("asks the port check for versions only", async () => {
    site({ "/": DRUPAL });
    const d = db();
    await executeVersionRecheck(d.client, "s1", "o1", SITE, { profile: "exposure", toolOverrides: SERVICE.toolOverrides });
    expect(exposureMock).toHaveBeenCalledWith(SITE, expect.objectContaining({ versionsOnly: true }));
  });

  it("leaves out a port tool an admin has switched off, so the answer is Couldn't check", async () => {
    site({ "/": DRUPAL });
    const d = db({ tool_kill_switches: [{ tool_name: "nmap", disabled: true }] });
    await executeVersionRecheck(d.client, "s1", "o1", SITE, SERVICE);
    expect(nmapMock).not.toHaveBeenCalled();
    expect(unreadReason(["builtin.service-version"], evidence(d))).toBe("The service check didn't run to the end.");
  });

  it("sends nothing when the kill switches can't be read", async () => {
    site({ "/": DRUPAL });
    const d = db();
    d.fail({ table: "tool_kill_switches", op: "select", message: "timeout" });
    expect(await executeVersionRecheck(d.client, "s1", "o1", SITE, SERVICE)).toMatchObject({ ok: false });
    expect(sent).toEqual([]);
    expect(nmapMock).not.toHaveBeenCalled();
  });

  it("records a crashed port tool as an error, not as no open ports", async () => {
    site({ "/": DRUPAL });
    nmapMock.mockRejectedValue(new Error("killed"));
    const d = db();
    expect(await executeVersionRecheck(d.client, "s1", "o1", SITE, SERVICE)).toEqual({ ok: true });
    expect(evidence(d)).toMatchObject({ extended: { nmap: { status: "error" } } });
  });

  // The old path stored an error page as a page with no products on it, which a
  // KEV recheck then read as fixed.
  it("never counts an error page as a product that has gone", async () => {
    site({ "/": 503 });
    const d = db();
    expect(await executeVersionRecheck(d.client, "s1", "o1", SITE, kevConfig())).toEqual({ ok: true });
    expect(unreadReason(["builtin.web-version"], evidence(d))).toBe("We couldn't load the site to read its versions.");
    expect(recheckVerdict(evidence(d), "Drupal", [{ source: "nvd", endExcluding: "10.2.4" }])).toMatchObject({ status: "unverified" });
  });

  it("never counts libraries it failed to read as gone", async () => {
    let loads = 0;
    site({});
    vi.stubGlobal("fetch", vi.fn(async () => {
      if (++loads > 1) throw new Error("reset");
      return new Response(DRUPAL, { status: 200 });
    }));
    const d = db();
    await executeVersionRecheck(d.client, "s1", "o1", SITE, WEB);
    expect(recheckVerdict(evidence(d), "jQuery", [{ source: "nvd", endExcluding: "3.5.0" }])).toMatchObject({ status: "unverified" });
  });

  it("never counts a site that doesn't answer as one with nothing on it", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("connection refused"); }));
    const d = db();
    expect(await executeVersionRecheck(d.client, "s1", "o1", SITE, WEB)).toEqual({ ok: true });
    expect(evidence(d)).toMatchObject({ fingerprint: { status: "error" }, webapp: { status: "error" } });
  });

  it("keeps a CMS whose version isn't shown, with no version rather than as gone", async () => {
    site({ "/": DRUPAL, "/CHANGELOG.txt": "nothing about the release" });
    const d = db();
    await executeVersionRecheck(d.client, "s1", "o1", SITE, WEB);
    expect(evidence(d)).toMatchObject({ webapp: { status: "checked", drupal: { version: null } } });
    expect(recheckVerdict(evidence(d), "Drupal", [{ source: "nvd", endExcluding: "10.2.4" }])).toMatchObject({ status: "confirmed", tier: "possibly_affected" });
  });

  it("works before the tool switches exist", async () => {
    site({ "/": DRUPAL });
    const d = db();
    d.fail({ table: "tool_kill_switches", op: "select", message: "missing", code: "42P01" });
    expect(await executeVersionRecheck(d.client, "s1", "o1", SITE, SERVICE)).toEqual({ ok: true });
    expect(nmapMock).toHaveBeenCalledTimes(1);
  });

  it("fails the recheck when its evidence or status can't be saved", async () => {
    for (const [table, op] of [["version_reads", "upsert"], ["scans", "update"]] as const) {
      site({ "/": DRUPAL });
      const d = db();
      d.fail({ table, op, message: "constraint" });
      expect(await executeVersionRecheck(d.client, "s1", "o1", SITE, WEB)).toEqual({ ok: false, error: expect.stringContaining("constraint") });
    }
  });
});
