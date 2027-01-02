// @vitest-environment node
// How runAllChecks fits its checks together. The checks themselves are stubbed.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const c = vi.hoisted(() => ({ results: {} as Record<string, (...args: unknown[]) => unknown>, calls: [] as string[] }));
const stub = vi.hoisted(() => (names: string[]) => async (original: () => Promise<Record<string, unknown>>) => ({
  ...(await original()),
  ...Object.fromEntries(
    names.map((name) => [
      name,
      async (...args: unknown[]) => {
        c.calls.push(name);
        return c.results[name]?.(...args) ?? { status: "error", note: "stub" };
      },
    ])
  ),
}));
vi.mock("./tls", stub(["checkTls"]));
vi.mock("./headers", stub(["checkHeaders"]));
vi.mock("./dns", stub(["checkDns"]));
vi.mock("./exposure", stub(["checkExposure"]));
vi.mock("./directoryListing", stub(["checkDirectoryListing"]));
vi.mock("./cloudMisconfig", stub(["checkCloudMisconfig"]));
vi.mock("./fingerprint", stub(["checkFingerprint"]));
vi.mock("./ports", stub(["checkOpenPorts"]));
vi.mock("./recon", stub(["checkRecon"]));
vi.mock("./safeBrowsing", stub(["checkSafeBrowsing"]));
vi.mock("./waybackDiscovery", stub(["checkWaybackDiscovery"]));
vi.mock("./hibp", stub(["checkHibp"]));
vi.mock("./businessLogic", stub(["checkBusinessLogic"]));
vi.mock("./domainRegistration", stub(["checkDomainRegistration"]));
vi.mock("./backendExposure", stub(["checkBackendExposure"]));
vi.mock("./graphql", stub(["checkGraphql"]));
vi.mock("./aiTools", stub(["checkAiTools"]));
vi.mock("./jsSecrets", stub(["checkJsSecrets"]));
vi.mock("./crawler", stub(["checkCrawl"]));
vi.mock("./playwright", stub(["checkPlaywrightPageLoad"]));
vi.mock("./webapp", stub(["checkWebApp"]));
vi.mock("./apiSpec", stub(["checkApiSpecPassive"]));
vi.mock("./endOfLife", stub(["checkEndOfLife"]));
vi.mock("./scriptInventory", stub(["checkScriptInventory"]));
vi.mock("./cookieConsent", stub(["runCookieConsent"]));
vi.mock("./wpvdb", stub(["checkWpVulnDb"]));
vi.mock("./softwareCveDb", stub(["checkSoftwareCveDb"]));
vi.mock("./takeover", stub(["checkTakeover"]));
vi.mock("./subdomainCerts", stub(["checkSubdomainCerts"]));

import { canDetectFromResults } from "../findingLifecycle";
import { runAllChecks, summariseResults } from "./index";

const SITE = "https://example.com";
const software = (extra = {}) => ({ status: "checked", technologies: [], riskySoftware: [], ...extra });

beforeEach(() => {
  c.results = {};
  c.calls = [];
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe("runAllChecks", () => {
  it("gives every check's result its own place", async () => {
    const own: Record<string, string> = {
      checkTls: "tls", checkHeaders: "headers", checkDns: "dns", checkExposure: "exposure", checkDirectoryListing: "directoryListing",
      checkCloudMisconfig: "cloudMisconfig", checkFingerprint: "fingerprint", checkOpenPorts: "ports", checkRecon: "recon", checkSafeBrowsing: "safeBrowsing",
      checkWaybackDiscovery: "waybackDiscovery", checkHibp: "hibp", checkBusinessLogic: "businessLogic", checkDomainRegistration: "domainRegistration",
      checkBackendExposure: "backendExposure", checkGraphql: "graphql", checkJsSecrets: "jsSecrets", checkAiTools: "aiTools",
    };
    for (const name of Object.keys(own)) c.results[name] = () => ({ status: "error", note: name });
    const results = (await runAllChecks(SITE)) as unknown as Record<string, { note?: string }>;
    expect(Object.fromEntries(Object.entries(own).map(([name, key]) => [name, results[key].note]))).toEqual(Object.fromEntries(Object.keys(own).map((n) => [n, n])));
  });

  it("starts nothing in ZAP, which is the deep scan's job: this suite runs for the safe profile too", async () => {
    vi.stubEnv("ZAP_API_URL", "http://zap.test");
    vi.stubEnv("ZAP_API_KEY", "k");
    const fetched = vi.fn(async () => ({ ok: true, json: async () => ({ scan: "1" }) }));
    vi.stubGlobal("fetch", fetched);
    expect(await runAllChecks(SITE)).not.toHaveProperty("zap");
    expect(fetched).not.toHaveBeenCalled();
  });

  it("gets on with the slow checks while crt.sh is still being tried, then uses its list", async () => {
    let answer!: (v: unknown) => void;
    c.results.checkRecon = () => new Promise((resolve) => (answer = resolve));
    c.results.checkTakeover = () => ({ status: "checked", hostsChecked: 1, dangling: [] });
    const running = runAllChecks(SITE);
    await vi.waitFor(() => expect(c.calls).toEqual(expect.arrayContaining(["checkPlaywrightPageLoad", "checkCrawl", "checkSoftwareCveDb"])));
    expect(c.calls).not.toContain("checkTakeover");
    answer({ status: "checked", ip: null, shodan: null, subdomains: [{ name: "a.example.com", issuer: "", notBefore: "" }] });
    expect((await running).takeover).toMatchObject({ status: "checked" });
  });

  it("doesn't look for takeovers, or call them fixed, without the certificate list", async () => {
    c.results.checkRecon = () => ({ status: "checked", ip: null, shodan: null, subdomains: [], ctLookupFailed: true });
    const results = await runAllChecks(SITE);
    expect([results.takeover?.status, results.subdomainCerts?.status]).toEqual(["error", "error"]);
    expect(c.calls).not.toContain("checkTakeover");
  });

  it("lets the certificate check look up earlier scans only when there is a database", async () => {
    const certs = vi.fn<(...args: unknown[]) => unknown>(() => ({ status: "error", note: "stub" }));
    Object.assign(c.results, { checkRecon: () => ({ status: "checked", ip: null, shodan: null, subdomains: [] }), checkSubdomainCerts: certs });
    await runAllChecks(SITE);
    await runAllChecks(SITE, { from: () => { throw new Error("down"); } } as never, "owner");
    expect(certs.mock.calls.map((args) => typeof args[3])).toEqual(["undefined", "function"]);
    expect(await (certs.mock.calls[1][3] as () => Promise<unknown>)()).toBeNull();
  });

  const NOTHING = () => ({ status: "not_applicable", note: "nothing to look up" });
  it.each([
    ["the site didn't answer", () => ({ status: "error", note: "down" }), "error"],
    ["it sent an error page", () => software({ httpStatus: 503 }), "error"],
    ["the software was read", () => software(), "not_applicable"],
  ])("software lookups with nothing to look up, when %s", async (_when, fingerprint, expected) => {
    Object.assign(c.results, { checkFingerprint: fingerprint, checkSoftwareCveDb: NOTHING, checkEndOfLife: NOTHING });
    const results = await runAllChecks(SITE);
    expect([results.softwareCveDb?.status, results.endOfLife?.status]).toEqual([expected, expected]);
  });

  const jQueryRead = () => ({ status: "checked", jsLibraries: [{ name: "jQuery", version: "3.7.1", isVulnerable: false, reason: "" }] });
  const OLD_SOFTWARE = ["eol.unsupported:php", "eol.approaching:nginx", "softwareCveDb.nvdCpe:php-php:7.4", "softwareCveDb.wordpressCore:1"];
  it.each([
    ["didn't answer", () => ({ status: "error", note: "down" }), false],
    ["sent an error page", () => software({ httpStatus: 503 }), false],
    ["was read", () => software(), true],
  ])("reading only the page's scripts settles those libraries, not the server's software, when the site %s", async (_when, fingerprint, settled) => {
    Object.assign(c.results, {
      checkFingerprint: fingerprint,
      checkWebApp: jQueryRead,
      checkEndOfLife: () => ({ status: "checked", items: [], evaluated: ["jQuery"] }),
      checkSoftwareCveDb: () => ({ status: "checked", findings: [] }),
    });
    const canSee = canDetectFromResults(await runAllChecks(SITE));
    expect(OLD_SOFTWARE.map((checkId) => canSee({ checkId }))).toEqual(OLD_SOFTWARE.map(() => settled));
    expect(canSee({ checkId: "eol.unsupported:jquery" })).toBe(true);
  });

  it("doesn't take the software on an error page for the site's own", async () => {
    Object.assign(c.results, {
      checkFingerprint: () => software({ httpStatus: 503, technologies: [{ name: "Apache", version: "2.4.62", confidence: "high" }] }),
      checkEndOfLife: () => ({ status: "checked", items: [], evaluated: ["Apache"] }),
    });
    expect(canDetectFromResults(await runAllChecks(SITE))({ checkId: "eol.unsupported:apache-http-server" })).toBe(false);
  });

  it.each([
    ["didn't answer", () => ({ status: "error", note: "down" }), true],
    ["sent an error page", () => software({ httpStatus: 503 }), true],
    ["was read", () => software(), false],
  ])("tells the web app check whether the CMS is unknown or absent, when the site %s", async (_when, fingerprint, unread) => {
    const webapp = vi.fn(() => ({ status: "error", note: "stub" }));
    Object.assign(c.results, { checkFingerprint: fingerprint, checkWebApp: webapp });
    await runAllChecks(SITE);
    expect(webapp).toHaveBeenCalledWith(SITE, expect.objectContaining({ isWordPress: false, unread }));
  });

  it("doesn't take unread pages for a site with no WordPress plugins", async () => {
    c.results.checkWpVulnDb = NOTHING;
    expect((await runAllChecks(SITE)).wpVulnDb.status).toBe("error");
  });
});

it("doesn't report a mail record as missing when its lookup got no answer", async () => {
  c.results.checkDns = () => ({
    status: "checked",
    incompleteChecks: ["dns.dmarc-missing"],
    spf: { present: false, record: null, issues: [], lookupCount: null, lookupError: false },
    dkim: { found: false, selector: null, record: null, selectorsTried: 0, issues: [] },
    dmarc: { present: false, record: null, policy: null, pct: null, issues: [], partialEnforcement: false, noReporting: false },
    caa: { present: true, records: [], issues: [] },
    dnssec: { likelySigned: true, note: "" },
    mtaSts: { dnsRecordPresent: false, policyFetched: false, mode: null, issues: [] },
    tlsRpt: { present: false, record: null, issues: [] },
    ipv6: false,
    mxCount: 0,
  });
  const ids = summariseResults(await runAllChecks(SITE)).findings.map((f) => f.checkId);
  expect(ids).toContain("dns.spf-missing");
  expect(ids).not.toContain("dns.dmarc-missing");
});
