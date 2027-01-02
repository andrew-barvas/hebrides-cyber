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
// Raw connections: what each port (net) or host (tls) does. A list is one outcome per try, the last repeating.
type Outcome = "open" | "silent" | string;
const wire = vi.hoisted(() => ({ ports: {} as Record<number, Outcome[]>, otherPorts: "ECONNREFUSED" as Outcome, hosts: {} as Record<string, Outcome> }));
const socketFor = vi.hoisted(() => async (outcome: () => Outcome) => {
  const { EventEmitter } = await import("node:events");
  return (onConnect?: () => void, extra: object = {}) => {
    const socket = Object.assign(new EventEmitter(), { destroy() {}, end() {}, setTimeout() {}, ...extra });
    const what = outcome();
    queueMicrotask(() => {
      if (what === "open") onConnect?.();
      else if (what === "silent") socket.emit("timeout");
      else socket.emit("error", Object.assign(new Error(what), { code: what }));
    });
    return socket;
  };
});
vi.mock("node:net", async (original) => {
  // publicNetwork.ts needs the real Socket and isIP.
  const real = await original<typeof import("node:net")>();
  let port = 0;
  const make = await socketFor(() => {
    const plan = wire.ports[port];
    return plan ? (plan.length > 1 ? plan.shift()! : plan[0]) : wire.otherPorts;
  });
  const createConnection = (opts: { port: number }, onConnect?: () => void) => {
    port = opts.port;
    return make(onConnect);
  };
  return { ...real, createConnection, default: { ...real, createConnection } };
});
vi.mock("node:tls", async () => {
  let host = "";
  const make = await socketFor(() => wire.hosts[host] ?? "ENOTFOUND");
  const connect = (opts: { host: string }, onConnect?: () => void) => {
    host = opts.host;
    return make(onConnect, {
      getPeerCertificate: () => ({ subject: { CN: opts.host }, issuer: { O: "Test CA" }, valid_to: "Jan  1 00:00:00 2099 GMT", fingerprint256: opts.host }),
      getProtocol: () => "TLSv1.3",
      getCipher: () => ({ name: "TLS_AES_128_GCM_SHA256" }),
    });
  };
  return { connect, default: { connect } };
});
const tool = vi.hoisted(() => ({ stdout: "" }));
vi.mock("../execTool", () => ({ execTool: vi.fn(async () => ({ stdout: tool.stdout, stderr: "" })) }));

import { canDetectFromResults } from "../findingLifecycle";
import { checkBackendExposure } from "./backendExposure";
import { checkBusinessLogic } from "./businessLogic";
import { checkCloudMisconfig } from "./cloudMisconfig";
import { checkDirectoryListing } from "./directoryListing";
import { checkDns } from "./dns";
import { checkExposure } from "./exposure";
import { checkFingerprint } from "./fingerprint";
import { checkAiTools } from "./aiTools";
import { checkGraphql } from "./graphql";
import { checkJsSecrets } from "./jsSecrets";
import { checkOpenPorts } from "./ports";
import { setRetireRepositoryForTests } from "./retireJs";
import { checkSubdomainCerts } from "./subdomainCerts";
import { runSubdomainDiscovery } from "./subdomains";
import { checkTakeover } from "./takeover";
import { checkWaybackDiscovery, waybackCheckId } from "./waybackDiscovery";
import { checkWebApp } from "./webapp";

const SITE = "https://example.com";
const REF = "abcdefghijklmnopqrst";
const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString("base64url");
const ANON = `${b64({ alg: "HS256" })}.${b64({ iss: "supabase", ref: REF, role: "anon" })}.c2lnbmF0dXJl`;

const PAGE = `<html><link href="/wp-content/themes/acme/style.css"><script src="/app.js"></script><img src="https://acme-files.s3.amazonaws.com/a.png">
<script>createClient("https://${REF}.supabase.co","${ANON}");db.from("orders");s.storage.from("avatars")</script></html>`;

const page = () => Object.defineProperty(new Response(PAGE, { headers: { "content-type": "text/html" } }), "url", { value: `${SITE}/` });

type Failure = "dropped" | 408 | 429 | 502 | 503 | 504 | 522 | null;
/** The front page (and `also`) loads; every other request ends in `failure`, or a plain 404 when null. */
function serve(failure: Failure, also: Record<string, string> = {}) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL, init?: { method?: string }) => {
      const url = String(input);
      if (url === SITE || (url === `${SITE}/` && init?.method !== "HEAD")) return page();
      const body = also[new URL(url).pathname];
      if (body !== undefined) return new Response(body);
      if (failure === "dropped") throw new TypeError("fetch failed");
      return new Response("", { status: failure ?? 404 });
    })
  );
}

const ANY_CMS = { isWordPress: true, isJoomla: true, isDrupal: true, isMagento: true, isShopify: true };
const NO_CMS = { isWordPress: false, isJoomla: false, isDrupal: false, isMagento: false, isShopify: false };
const EOL = (product: string) => [`eol.unsupported:${product}`, `eol.approaching:${product}`];
/** Findings read from the page itself. */
const FROM_PAGE = ["webapp.dangerous-methods", "webapp.cors-reflected", "webapp.cors-reflected-creds", "webapp.missing-sri:script:https://cdn.example/a.js", "webapp.vulnerable-js-lib:jQuery", ...EOL("jquery")];
const FROM_CMS = [
  "webapp.wp-xmlrpc", "webapp.wp-user-enum", "webapp.wp-debug-log", "webapp.wp-readme", "webapp.wp-cron", "webapp.wp-plugin-detected:wordpress-seo",
  "wpvdb.plugin-vulnerability:wordpress-seo:1", "wpvdb.theme-vulnerability:acme:1",
  "webapp.joomla-version-disclosed", "webapp.joomla-install-files", ...EOL("joomla"),
  "webapp.drupal-version-disclosed", "webapp.drupal-update-php", "webapp.drupal-jsonapi-exposed", "webapp.drupal-uid1-enumerable", ...EOL("drupal"),
  "webapp.magento-env-php-exposed", "webapp.magento-downloader-accessible", "webapp.magento-default-admin-path",
];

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
  {
    check: "checkWaybackDiscovery",
    key: "waybackDiscovery",
    run: () => checkWaybackDiscovery(SITE),
    open: [waybackCheckId("/admin-old")],
    also: { "/cdx/search/cdx": JSON.stringify([["original", "statuscode", "mimetype"], [`${SITE}/admin-old`, "200", "text/html"]]) },
  },
  { check: "checkBusinessLogic", key: "businessLogic", run: () => checkBusinessLogic(SITE), open: ["business-logic.open-redirect:next", "business-logic.no-rate-limit"] },
  {
    check: "checkGraphql",
    key: "graphql",
    run: () => checkGraphql(SITE),
    open: ["graphql.introspection:/graphql", "graphql.suggestions:/graphql", "graphql.ide:/graphql", "graphql.ide:/graphiql"],
    also: { "/gql": "not GraphQL" },
  },
  {
    check: "checkGraphql (IDE pages)",
    key: "graphql",
    run: () => checkGraphql(SITE),
    open: ["graphql.ide:/graphiql"],
    also: { "/graphql": `{"data":{"__typename":"Query"}}` },
  },
  { check: "checkAiTools", key: "aiTools", run: () => checkAiTools(SITE), // Not Ollama or Flowise: the front page alone rules those out, and it loads here.
    open: ["ai-tools.unclaimed:n8n:443", "ai-tools.no-sign-in:open-webui:443", "ai-tools.known-flaw:langflow:443"] },
  {
    check: "checkWebApp",
    key: "webapp",
    run: () => checkWebApp(SITE, ANY_CMS),
    open: ["webapp.robots-sensitive-paths", "webapp.error-disclosure", "webapp.vulnerable-js-lib:jQuery", ...EOL("jquery"), ...FROM_CMS],
  },
];

const couldSee = (key: string, result: unknown, checkId: string) => canDetectFromResults({ [key]: result })({ checkId });

beforeEach(() => {
  dns.fail = null;
  dns.cnames = {};
  tool.stdout = "";
  Object.assign(wire, { ports: {}, otherPorts: "ECONNREFUSED", hosts: {} });
  setRetireRepositoryForTests({});
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("a web request that got no answer", () => {
  for (const c of WEB) {
    it.each(["dropped", 408, 429, 502, 503, 504, 522] as const)(`${c.check}: leaves the open finding alone when requests end in %s`, async (failure) => {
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

  it.each(["dropped", 503] as const)("checkWebApp: an unread page (%s) leaves what it, and the checks fed by it, found", async (failure) => {
    const answers = { "/robots.txt": "User-agent: *" };
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL) => {
        const body = answers[new URL(String(input)).pathname as keyof typeof answers];
        if (body) return new Response(body);
        if (failure === "dropped") throw new TypeError("fetch failed");
        return new Response("", { status: failure });
      })
    );
    const ids = [...FROM_PAGE, ...FROM_CMS, "webapp.wp-plugins-unversioned", "webapp.wp-plugin-detected:unlisted", "webapp.shopify-admin-token-exposed"];
    const result = await checkWebApp(SITE, ANY_CMS);
    expect(result.status).toBe("checked");
    expect(ids.filter((id) => couldSee("webapp", result, id))).toEqual([]);
  });

  it("checkWebApp: is an error when nothing answers, and still speaks for the checks it feeds", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("", { status: 503 })));
    const result = await checkWebApp(SITE, NO_CMS);
    expect(result.status).toBe("error");
    expect([...EOL("jquery"), ...EOL("drupal"), "wpvdb.plugin-vulnerability:a:1", "webapp.wp-xmlrpc"].filter((id) => couldSee("webapp", result, id))).toEqual([]);
  });

  it("checkWebApp: without the retire.js data it can't call a library fixed", async () => {
    serve(null);
    setRetireRepositoryForTests(null);
    expect(couldSee("webapp", await checkWebApp(SITE, NO_CMS), "webapp.vulnerable-js-lib:jQuery")).toBe(false);
  });

  describe("checkWebApp: a page script that doesn't load", () => {
    const TAG = "https://tag.example/t.js";
    const JQUERY = "https://cdn.example/jquery-3.7.1.min.js";
    const library = (name: string) => ({ extractors: { filename: [`${name}-(§§version§§)(?:\\.min)?\\.js`], filecontent: [`${name} v(§§version§§)`] } });
    const lib = (name: string) => `webapp.vulnerable-js-lib:${name}`;
    const fail = (code: string) => () => Promise.reject(Object.assign(new TypeError("fetch failed"), { cause: Object.assign(new Error(code), { code }) }));
    const TIMEOUT = fail("UND_ERR_CONNECT_TIMEOUT");

    /** Scans a page with these scripts, and says which of `ids` it left open. */
    async function leftOpen(scripts: Record<string, () => Promise<Response>>, ids: string[]) {
      setRetireRepositoryForTests({ jquery: library("jquery"), bootstrap: library("bootstrap"), "moment.js": library("moment") });
      const html = Object.keys(scripts).map((src) => `<script src="${src}"></script>`).join("");
      vi.stubGlobal(
        "fetch",
        vi.fn(async (input: string | URL) => {
          const url = String(input);
          return url === SITE ? new Response(html) : (scripts[url]?.() ?? new Response("", { status: 404 }));
        })
      );
      const result = await checkWebApp(SITE, NO_CMS);
      return ids.filter((id) => !couldSee("webapp", result, id));
    }
    const ok = (body = "x") => async () => new Response(body);
    const ALL = [lib("jQuery"), lib("Bootstrap"), lib("Moment.js"), ...EOL("jquery"), ...EOL("bootstrap")];

    it("holds nothing open when its hostname no longer exists: nobody can load it", async () => {
      expect(await leftOpen({ [JQUERY]: ok(), [TAG]: fail("ENOTFOUND") }, ALL)).toEqual([]);
    });

    it("holds everything open when the site's DNS lookup merely failed", async () => {
      expect(await leftOpen({ [TAG]: fail("EAI_AGAIN") }, ALL)).toEqual(ALL);
    });

    it.each([
      ["times out", TIMEOUT],
      ["answers 429", async () => new Response("", { status: 429 })],
      ["answers 503", async () => new Response("", { status: 503 })],
    ])("holds open the libraries not read anywhere, but not one read from another script, when it %s", async (_how, outcome) => {
      expect(await leftOpen({ [JQUERY]: ok(), [TAG]: outcome }, ALL)).toEqual([lib("Bootstrap"), lib("Moment.js"), ...EOL("bootstrap")]);
    });

    it("counts a version read from a script's body too", async () => {
      expect(await leftOpen({ "https://cdn.example/bundle.js": ok("/*! jquery v3.7.1 */"), [TAG]: TIMEOUT }, [lib("jQuery")])).toEqual([]);
    });

    it("holds a library open when its own address names it without a version: it may be an old second copy", async () => {
      expect(await leftOpen({ [JQUERY]: ok(), "https://old.example/jquery.min.js": TIMEOUT }, ALL)).toEqual(ALL);
    });

    it("needn't load to be read when its address gives the version", async () => {
      expect(await leftOpen({ [JQUERY]: TIMEOUT }, [lib("jQuery"), ...EOL("jquery")])).toEqual([]);
    });
  });

  it("checkWebApp: CMS findings stay open when the CMS couldn't be read, and close when it has gone", async () => {
    serve(null);
    const unknown = await checkWebApp(SITE, { ...NO_CMS, unread: true });
    expect(FROM_CMS.filter((id) => couldSee("webapp", unknown, id))).toEqual([]);
    const gone = await checkWebApp(SITE, NO_CMS);
    expect(FROM_CMS.filter((id) => !couldSee("webapp", gone, id))).toEqual([]);
  });
});

describe("a connection that got no answer", () => {
  const REDIS = "ports.risky-port:6379";
  const portsSee = async () => couldSee("ports", await checkOpenPorts(SITE), REDIS);

  it.each(["silent", "EHOSTUNREACH", "ENOTFOUND", "EMFILE"])("checkOpenPorts: is an error when every port is %s", async (outcome) => {
    wire.otherPorts = outcome;
    expect((await checkOpenPorts(SITE)).status).toBe("error");
    expect(await portsSee()).toBe(false);
  });

  it.each(["EAI_AGAIN", "EMFILE", "ECONNRESET"])("checkOpenPorts: leaves a port alone when its own probe fails with %s", async (code) => {
    wire.ports = { 443: ["open"], 6379: [code] };
    expect(await portsSee()).toBe(false);
  });

  it("checkOpenPorts: tries a silent port again, so one lost packet hides nothing", async () => {
    wire.ports = { 443: ["open"], 6379: ["silent", "open"] };
    const result = await checkOpenPorts(SITE);
    expect(result.status === "checked" && result.riskyPorts.map((p) => p.port)).toEqual([6379]);
  });

  it.each([
    ["refused", ["ECONNREFUSED"]],
    ["firewalled while the host still answers elsewhere", ["silent"]],
  ])("checkOpenPorts: can call it fixed once the port is %s", async (_what, plan) => {
    wire.ports = { 443: ["open"], 6379: plan };
    expect(await portsSee()).toBe(true);
  });

  it("checkOpenPorts: a site on an unlisted port proves the host is up, so firewalled ports can close", async () => {
    wire.otherPorts = "silent";
    wire.ports = { 9443: ["open"] };
    const result = await checkOpenPorts("https://example.com:9443/");
    expect(couldSee("ports", result, REDIS)).toBe(true);
    expect(result).toMatchObject({ status: "checked", openPorts: [] });
  });

  type Past = { certName: string; hosts: string[] }[] | null;
  const certs = async (hosts: Record<string, Outcome>, past?: Past) => {
    wire.hosts = hosts;
    const entries = Object.keys(hosts).map((name) => ({ name, issuer: "", notBefore: "" }));
    return checkSubdomainCerts(SITE, entries, null, past === undefined ? undefined : async () => past);
  };
  const CERTS = ["subdomain-certs.expired:*.example.com", "subdomain-certs.expiring:shop.example.com"];

  it.each(["silent", "ECONNRESET", "EAI_AGAIN"])("checkSubdomainCerts: one host ending in %s leaves certificate findings alone", async (outcome) => {
    const result = await certs({ "ok.example.com": "open", "shop.example.com": outcome });
    expect(result.status).toBe("checked");
    expect(CERTS.filter((id) => couldSee("subdomainCerts", result, id))).toEqual([]);
  });

  const SILENT_SHOP = { "ok.example.com": "open", "shop.example.com": "silent" };

  it("checkSubdomainCerts: a silent host holds open only the certificates it was seen serving", async () => {
    const result = await certs(SILENT_SHOP, [
      { certName: "*.example.com", hosts: ["ok.example.com", "shop.example.com"] },
      { certName: "ok.example.com", hosts: ["ok.example.com"] },
    ]);
    const see = (id: string) => couldSee("subdomainCerts", result, id);
    expect([see("subdomain-certs.expired:*.example.com"), see("subdomain-certs.expiring:*.example.com")]).toEqual([false, false]);
    expect([see("subdomain-certs.expired:ok.example.com"), see("subdomain-certs.expiring:ok.example.com")]).toEqual([true, true]);
  });

  it("checkSubdomainCerts: a host that never served a reported certificate holds nothing open", async () => {
    const result = await certs(SILENT_SHOP, []);
    expect(CERTS.filter((id) => !couldSee("subdomainCerts", result, id))).toEqual([]);
  });

  it("checkSubdomainCerts: leaves them all alone when the history can't be read", async () => {
    const result = await certs(SILENT_SHOP, null);
    expect(CERTS.filter((id) => couldSee("subdomainCerts", result, id))).toEqual([]);
  });

  it.each(["open", "ENOTFOUND", "ECONNREFUSED"])("checkSubdomainCerts: can call them fixed when the other host is %s", async (outcome) => {
    const result = await certs({ "ok.example.com": "open", "shop.example.com": outcome });
    expect(CERTS.filter((id) => !couldSee("subdomainCerts", result, id))).toEqual([]);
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
  checkSafeBrowsing: "one request: an error result when it fails (safeBrowsing.test.ts)",
  checkHibp: "one request: an error result when it fails (hibp.test.ts)",
  checkDomainRegistration: "one request: an error result when it fails (domainRegistration.test.ts)",
  checkRecon: "incompleteChecks (recon.test.ts)",
  checkCrawl: "\"partial\" when pages are missed (crawler.test.ts)",
  checkPlaywrightPageLoad: "one page load: an error result when it fails (playwright.test.ts)",
  checkApiSpecPassive: "incompleteChecks (apiSpec.passive.test.ts)",
  checkScriptInventory: "\"partial\" without the browser (scriptInventory.test.ts)",
};

it("covers every check a scan runs", () => {
  const source = readFileSync(path.join(process.cwd(), "src/lib/scanners/index.ts"), "utf8");
  const body = source.slice(source.indexOf("export async function runAllChecks("));
  const run = new Set([...body.matchAll(/\b(check[A-Z]\w+)\(\s*targetUrl/g)].map((m) => m[1]));
  const covered = new Set([...WEB.map((c) => c.check.split(" ")[0]), "checkFingerprint", "checkDns", "checkTakeover", "checkOpenPorts", "checkSubdomainCerts", ...Object.keys(ELSEWHERE)]);
  expect(run.size).toBeGreaterThan(20);
  expect([...run].filter((c) => !covered.has(c))).toEqual([]);
});
