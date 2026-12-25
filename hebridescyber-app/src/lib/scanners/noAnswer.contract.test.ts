// @vitest-environment node
// Rule 7 for every check at once: a request that got no answer is not a clean
// result. If it were, findingLifecycle.ts would mark last scan's finding fixed
// and close its ticket because the network blipped. Each case has a finding
// that was open before, cuts the network, and asks the real lifecycle code
// whether this scan could have seen it. A control run, where everything
// answers "not there", must say yes, so nothing passes by never finishing.
import { readFileSync } from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const dns = vi.hoisted(() => ({ fail: null as string | null, cnames: {} as Record<string, string[]> }));
vi.mock("node:dns/promises", () => {
  const answer = async () => {
    throw Object.assign(new Error(dns.fail ?? "ENODATA"), { code: dns.fail ?? "ENODATA" });
  };
  const resolveCname = async (name: string) => (dns.cnames[name] && dns.fail !== "all" ? dns.cnames[name] : answer());
  class Resolver {
    resolve4 = answer;
    resolve6 = answer;
    resolveCname = resolveCname;
  }
  const exports = { resolveTxt: answer, resolveCaa: answer, resolve4: answer, resolve6: answer, resolveMx: answer, resolveCname, lookup: answer, Resolver };
  return { ...exports, default: exports };
});
const tool = vi.hoisted(() => ({ stdout: "" }));
vi.mock("../execTool", () => ({ execTool: vi.fn(async () => ({ stdout: tool.stdout, stderr: "" })) }));

import { canDetectFromResults } from "../findingLifecycle";
import { checkBackendExposure } from "./backendExposure";
import { checkCloudMisconfig } from "./cloudMisconfig";
import { checkDirectoryListing } from "./directoryListing";
import { checkDns } from "./dns";
import { checkExposure } from "./exposure";
import { checkFingerprint } from "./fingerprint";
import { checkJsSecrets } from "./jsSecrets";
import { runSubdomainDiscovery } from "./subdomains";
import { checkTakeover } from "./takeover";

const SITE = "https://example.com";
const REF = "abcdefghijklmnopqrst";
const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
const ANON = `${b64({ alg: "HS256" })}.${b64({ iss: "supabase", ref: REF, role: "anon" })}.c2lnbmF0dXJl`;

const PAGE = `<html><script src="/app.js"></script><img src="https://acme-files.s3.amazonaws.com/a.png">
<script>createClient("https://${REF}.supabase.co","${ANON}");db.from("orders");s.storage.from("avatars")</script></html>`;

type Failure = "dropped" | 429 | 503 | null;
/** The front page (and `also`) loads; every other request ends in `failure`, or a plain 404 when null. */
function serve(failure: Failure, also: Record<string, string> = {}) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL, init?: { method?: string }) => {
      const url = String(input);
      if (url === SITE || (url === `${SITE}/` && init?.method !== "HEAD")) return new Response(PAGE, { headers: { "content-type": "text/html" } });
      const body = also[new URL(url).pathname];
      if (body !== undefined) return new Response(body);
      if (failure === "dropped") throw new TypeError("fetch failed");
      return new Response("", { status: failure ?? 404 });
    })
  );
}

type Case = { check: string; key: string; run: () => Promise<unknown>; open: string[]; also?: Record<string, string> };

const WEB: Case[] = [
  { check: "checkExposure", key: "exposure", run: () => checkExposure(SITE), open: ["exposure.exposed-file:/.env"] },
  { check: "checkDirectoryListing", key: "directoryListing", run: () => checkDirectoryListing(SITE), open: ["directory-listing.open-directory:/uploads/"] },
  { check: "checkCloudMisconfig", key: "cloudMisconfig", run: () => checkCloudMisconfig(SITE), open: ["cloud-misconfig.public-bucket:s3:acme-files"] },
  { check: "checkJsSecrets", key: "jsSecrets", run: () => checkJsSecrets(SITE), open: ["js-secrets.exposed-key:stripe-secret"] },
  { check: "checkJsSecrets (source map)", key: "jsSecrets", run: () => checkJsSecrets(SITE), open: ["js-secrets.exposed-sourcemap:/app.js.map"], also: { "/app.js": "let a=1" } },
  { check: "checkBackendExposure", key: "backendExposure", run: () => checkBackendExposure(SITE), open: [`backend-exposure.service-key:${REF}`] },
  {
    check: "checkBackendExposure (tables and buckets)",
    key: "backendExposure",
    run: () => checkBackendExposure(SITE),
    open: [`backend-exposure.open-table:${REF}:orders`, `backend-exposure.storage-bucket:${REF}:avatars`],
    also: { "/app.js": "let a=1" },
  },
];

const couldSee = (key: string, result: unknown, checkId: string) => canDetectFromResults({ [key]: result })({ checkId });

beforeEach(() => {
  dns.fail = null;
  dns.cnames = {};
  tool.stdout = "";
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("a web request that got no answer", () => {
  for (const c of WEB) {
    it.each(["dropped", 429, 503] as const)(`${c.check}: leaves the open finding alone when requests end in %s`, async (failure) => {
      serve(failure, c.also);
      const result = await c.run();
      expect(c.open.filter((id) => couldSee(c.key, result, id))).toEqual([]);
    });

    it(`${c.check}: can call it fixed once everything answers`, async () => {
      serve(null, c.also);
      const result = await c.run();
      expect(c.open.filter((id) => !couldSee(c.key, result, id))).toEqual([]);
    });
  }

  it("checkFingerprint: an error page says nothing about the site's software", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("down", { status: 503 })));
    expect(couldSee("fingerprint", await checkFingerprint(SITE), "fingerprint.risky-library:jQuery")).toBe(false);
  });
});

describe("a DNS lookup that got no answer", () => {
  const MAIL = ["dns.spf-missing", "dns.spf-issues", "dns.dmarc-missing", "dns.dmarc-none", "dns.caa-missing", "dns.dkim-not-detected", "dns.mta-sts-missing", "dns.tls-rpt-missing"];

  it.each(["ETIMEOUT", "ESERVFAIL"])("checkDns: %s leaves every mail finding alone", async (code) => {
    serve("dropped");
    dns.fail = code;
    const result = await checkDns(SITE);
    expect(MAIL.filter((id) => couldSee("dns", result, id))).toEqual([]);
  });

  it("checkDns: can judge them once DNS answers", async () => {
    serve(null);
    const result = await checkDns(SITE);
    expect(MAIL.filter((id) => !couldSee("dns", result, id))).toEqual([]);
  });

  const HOST = "old.example.com";
  it.each([
    ["the CNAME lookup", "all", "ETIMEOUT"],
    ["the target's lookup", null, "ETIMEOUT"],
  ])("checkTakeover: leaves an open takeover alone when %s fails", async (_what, all, code) => {
    dns.cnames = all ? {} : { [HOST]: ["gone.azurewebsites.net"] };
    dns.fail = code;
    expect(couldSee("takeover", await checkTakeover(SITE, [HOST]), `takeover.dangling-cname:${HOST}`)).toBe(false);
  });

  it("checkTakeover: leaves it alone when the provider's page can't be read", async () => {
    dns.cnames = { [HOST]: ["acme.github.io"] };
    serve("dropped");
    expect(couldSee("takeover", await checkTakeover(SITE, [HOST]), `takeover.dangling-cname:${HOST}`)).toBe(false);
  });

  it("checkTakeover: can call it fixed once the record is gone", async () => {
    expect(couldSee("takeover", await checkTakeover(SITE, [HOST]), `takeover.dangling-cname:${HOST}`)).toBe(true);
  });

  const extended = (result: unknown, checkId: string) => canDetectFromResults({ extended: { subdomains: result } })({ checkId });

  it("runSubdomainDiscovery: a timeout is neither a takeover nor a fix", async () => {
    tool.stdout = `${HOST}\n`;
    dns.cnames = { [HOST]: ["gone.azurewebsites.net"] };
    dns.fail = "ETIMEOUT";
    const result = await runSubdomainDiscovery(SITE);
    expect(result.findings.map((f) => f.checkId)).toEqual([`subdomains.discovered:${HOST}`]);
    expect(result.findings[0].detail).not.toContain("does not currently resolve");
    expect(extended(result, `subdomains.takeover-candidate:${HOST}`)).toBe(false);
    expect(extended(result, `subdomains.sensitive-host:${HOST}`)).toBe(false);
  });

  it("runSubdomainDiscovery: reports the takeover when the target is proved gone", async () => {
    tool.stdout = `${HOST}\n`;
    dns.cnames = { [HOST]: ["gone.azurewebsites.net"] };
    dns.fail = "ENOTFOUND";
    const result = await runSubdomainDiscovery(SITE);
    expect(result.findings.map((f) => f.checkId)).toContain(`subdomains.takeover-candidate:${HOST}`);
  });
});

// Base checks not covered above, each with the reason. A new check in
// runAllChecks fails this test until it gets a case, or a reason here.
const ELSEWHERE: Record<string, string> = {
  checkTls: "one connection: an error result when it fails (tls.test.ts)",
  checkHeaders: "one request: an error result when it fails (headers.test.ts)",
  checkOpenPorts: "GAP: a filtered port and a dead network look the same",
  checkSafeBrowsing: "one request: an error result when it fails (safeBrowsing.test.ts)",
  checkWaybackDiscovery: "an unreadable archive is \"partial\"; GAP: a live re-check that fails",
  checkHibp: "one request: an error result when it fails (hibp.test.ts)",
  checkBusinessLogic: "GAP: a failed redirect probe is skipped",
  checkDomainRegistration: "one request: an error result when it fails (domainRegistration.test.ts)",
  checkGraphql: "GAP: one unreachable path among several",
  checkRecon: "incompleteChecks (recon.test.ts)",
  checkCrawl: "\"partial\" when pages are missed (crawler.test.ts)",
  checkPlaywrightPageLoad: "one page load: an error result when it fails (playwright.test.ts)",
  checkWebApp: "GAP: its CMS probes read a failed request as absent",
  checkZap: "runs in ZAP, not here",
  checkApiSpecPassive: "incompleteChecks (apiSpec.passive.test.ts)",
  checkScriptInventory: "\"partial\" without the browser (scriptInventory.test.ts)",
  checkSubdomainCerts: "an error when no host answers (subdomainCerts.test.ts); GAP: some hosts silent",
};

it("covers every check a scan runs", () => {
  const source = readFileSync(path.join(process.cwd(), "src/lib/scanners/index.ts"), "utf8");
  const body = source.slice(source.indexOf("export async function runAllChecks("));
  const run = new Set([...body.matchAll(/\b(check[A-Z]\w+)\(\s*targetUrl/g)].map((m) => m[1]));
  const covered = new Set([...WEB.map((c) => c.check.split(" ")[0]), "checkFingerprint", "checkDns", "checkTakeover", ...Object.keys(ELSEWHERE)]);
  expect(run.size).toBeGreaterThan(20);
  expect([...run].filter((c) => !covered.has(c))).toEqual([]);
});
