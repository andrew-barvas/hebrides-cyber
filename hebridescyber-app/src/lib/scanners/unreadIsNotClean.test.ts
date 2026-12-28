// @vitest-environment node
// The companion to noAnswer.contract.test.ts for the checks it doesn't reach:
// cloud accounts, command-line tools, repository files and the crawl. Each case
// has a finding that was open before, makes the check fail part or all of the
// way, and asks the real lifecycle code whether this run could have seen it.
// Each has a control, where the check does its job, that must say yes.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";

const exec = vi.hoisted(() => ({ run: vi.fn() }));
vi.mock("../execTool", () => ({ execTool: exec.run }));
const page = vi.hoisted(() => ({ status: 200, probeFails: false }));
vi.mock("playwright", () => {
  const response = () => ({ ok: () => page.status < 400, status: () => page.status });
  const main = {
    on() {}, goto: async () => response(), waitForLoadState: async () => undefined, title: async () => "t", url: () => "https://example.com/",
    context: () => ({ cookies: async () => [] }), screenshot: async () => Buffer.from(""), $$eval: async () => [], mainFrame: () => null,
  };
  const probe = { goto: async () => response(), locator: () => ({ count: async () => 0 }), close: async () => undefined };
  let opened = 0;
  const browser = {
    newPage: async () => {
      if (opened++ === 0) return main;
      if (page.probeFails) throw new Error("Target closed");
      return probe;
    },
    close: async () => {
      opened = 0;
    },
  };
  return { chromium: { launch: async () => browser } };
});

import { canDetectFromResults } from "../findingLifecycle";
import { runBadsecrets } from "../../worker/tools/badsecrets";
import { runJwtAnalysis } from "../../worker/tools/jwtAnalysis";
import { runNetworkExposure } from "../../worker/tools/networkExposure";
import { runNmap } from "../../worker/tools/nmap";
import { runNuclei } from "../../worker/tools/nuclei";
import { runSessionCheck } from "../../worker/tools/sessionCheck";
import { runWpScanCli } from "../../worker/tools/wpscan";
import { runCloudPostureChecks } from "./cloudPosture";
import { checkCrawl } from "./crawler";
import { incompleteChecksFor } from "./deepTls";
import { scanDependencyManifest } from "./dependencyManifest";
import { scanDockerBaseImage } from "./dockerBaseImage";
import { checkHeaders } from "./headers";
import { checkPlaywrightPageLoad } from "./playwright";
import { checkRecon } from "./recon";
import { checkTakeover, MAX_HOSTS } from "./takeover";

const SITE = "https://example.com";
/** Findings (of `ids`) this result could have seen, so could close. */
const closes = (results: Record<string, unknown>, ids: string[]) => ids.filter((id) => canDetectFromResults(results)({ checkId: id, metadata: { foundWithoutActiveTesting: true } }));
const extended = (key: string, result: unknown) => ({ extended: { [key]: result } });
const web = (answer: (url: string, init?: RequestInit) => Response | Promise<Response>) =>
  vi.stubGlobal("fetch", vi.fn(async (input: string | URL, init?: RequestInit) => answer(String(input), init)));

beforeEach(() => {
  exec.run.mockReset();
  Object.assign(page, { status: 200, probeFails: false });
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("cloud accounts", () => {
  const BUCKET = "cloudPosture.awsPublicS3:logs";
  const POLICY = "cloudPosture.awsPublicS3Policy:logs";
  const PASSWORDS = "cloudPosture.awsIamPasswordPolicy";
  const AWS = [BUCKET, POLICY, "cloudPosture.awsAccountPublicAccess", PASSWORDS];
  const BLOCKED = ["BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets"].map((t) => `<${t}>true</${t}>`).join("");
  const db = (data: unknown, error: unknown = null) => ({ from: () => ({ select: () => ({ eq: async () => ({ data, error }) }) }) }) as unknown as SupabaseClient;
  const aws = db([{ provider: "aws", credentials_encrypted: { accessKeyId: "a", secretAccessKey: "s" } }]);
  /** A healthy account with one private bucket, except where `broken` says otherwise. */
  const account = (broken: (url: string) => number | null = () => null) =>
    web((url) => {
      const status = broken(url);
      if (status) return new Response("", { status });
      if (url === "https://s3.amazonaws.com/") return new Response("<Name>logs</Name>");
      if (url.includes("policyStatus")) return new Response("", { status: 404 });
      if (url.includes("iam.")) return new Response("<MinimumPasswordLength>16</MinimumPasswordLength><ExpirePasswords>true</ExpirePasswords><PasswordReusePrevention>5</PasswordReusePrevention>");
      return new Response(BLOCKED);
    });

  it("can close findings once the account is read", async () => {
    account();
    const result = await runCloudPostureChecks(aws, "o1");
    expect(result).toMatchObject({ status: "checked", findings: [] });
    expect(closes(extended("cloudPosture", result), AWS)).toEqual(AWS);
  });

  it.each([401, 403, 500])("a credential refused with %s is an error, not a clean account", async (status) => {
    account(() => status);
    const result = await runCloudPostureChecks(aws, "o1");
    expect(result.status).toBe("error");
    expect(closes(extended("cloudPosture", result), AWS)).toEqual([]);
  });

  it("leaves open only the part it wasn't allowed to read", async () => {
    account((url) => (url.includes("iam.") ? 403 : null));
    expect(closes(extended("cloudPosture", await runCloudPostureChecks(aws, "o1")), AWS)).toEqual(AWS.filter((id) => id !== PASSWORDS));
    account((url) => (url.includes("policyStatus") ? 403 : null));
    expect(closes(extended("cloudPosture", await runCloudPostureChecks(aws, "o1")), AWS)).toEqual(AWS.filter((id) => id !== POLICY));
    account((url) => (url.includes("logs.") && url.includes("publicAccessBlock") ? 403 : null));
    expect(closes(extended("cloudPosture", await runCloudPostureChecks(aws, "o1")), AWS)).toEqual(AWS.filter((id) => id !== BUCKET));
  });

  it("leaves open the buckets past its limit", async () => {
    const names = Array.from({ length: 120 }, (_, i) => `b${i}`);
    web((url) => (url === "https://s3.amazonaws.com/" ? new Response(names.map((n) => `<Name>${n}</Name>`).join("")) : new Response(url.includes("policyStatus") ? "" : BLOCKED, { status: url.includes("policyStatus") ? 404 : 200 })));
    const result = await runCloudPostureChecks(aws, "o1");
    expect(closes(extended("cloudPosture", result), ["cloudPosture.awsPublicS3:b0", "cloudPosture.awsPublicS3:b119"])).toEqual(["cloudPosture.awsPublicS3:b0"]);
  });

  it("one provider's bad credential doesn't hold the other's findings open", async () => {
    account();
    const both = db([
      { provider: "aws", credentials_encrypted: { accessKeyId: "a", secretAccessKey: "s" } },
      { provider: "gcp", credentials_encrypted: { projectId: "p", serviceAccountKey: "{}" } },
    ]);
    expect(closes(extended("cloudPosture", await runCloudPostureChecks(both, "o1")), [BUCKET, "cloudPosture.gcpPublicBucket:x"])).toEqual([BUCKET]);
  });

  it("a failed read of the stored credentials isn't an account with none", async () => {
    expect((await runCloudPostureChecks(db(null, { message: "timeout" }), "o1")).status).toBe("error");
  });
});

describe("command-line tools", () => {
  const stdout = (text: string) => exec.run.mockResolvedValue({ stdout: text, stderr: "" });
  const up = () => web(() => new Response("ok"));

  describe("nuclei", () => {
    const ID = ["nuclei.finding:git-config"];
    /** nuclei exits 0, having written `file` (or nothing). */
    const wrote = (file: string | null) =>
      exec.run.mockImplementation(async (_bin: string, args: string[]) => {
        if (file !== null) await (await import("node:fs/promises")).writeFile(args[args.indexOf("-json-export") + 1], file);
        return { stdout: "", stderr: "" };
      });
    beforeEach(async () => {
      await (await import("node:fs/promises")).mkdir("/tmp", { recursive: true });
    });

    it.each([["no results file", null], ["an empty list", "[]"]])("can close findings when the site answers and nuclei left %s", async (_what, file) => {
      up();
      wrote(file);
      expect(closes(extended("nuclei", await runNuclei(SITE)), ID)).toEqual(ID);
    });
    it("a results file cut short is an error", async () => {
      up();
      wrote('[{"template-id":"a"');
      expect((await runNuclei(SITE)).status).toBe("error");
    });
    it.each([["is unreachable", () => Promise.reject(new TypeError("fetch failed"))], ["answers 522", () => new Response("", { status: 522 })]])("finding nothing on a site that %s is an error", async (_what, answer) => {
      web(answer);
      wrote("[]");
      expect((await runNuclei(SITE)).status).toBe("error");
    });
  });

  describe("WPScan", () => {
    const THEME = "wpscan.theme-vulnerability:astra";
    const IDS = ["wpscan.db-export:db-export", THEME];
    it("can close findings after a full run", async () => {
      stdout(JSON.stringify({ stop_time: 1766040000 }));
      expect(closes(extended("wpscan", await runWpScanCli(SITE)), IDS)).toEqual(IDS);
    });
    it("a run WPScan aborted is an error, whatever it exits with", async () => {
      const aborted = JSON.stringify({ scan_aborted: "The target is responding with a 403" });
      exec.run.mockRejectedValue(Object.assign(new Error("exit 4"), { stdout: aborted }));
      expect((await runWpScanCli(SITE)).status).toBe("error");
      stdout(aborted);
      expect((await runWpScanCli(SITE)).status).toBe("error");
    });
    it("an unreadable report is an error", async () => {
      stdout("{ cut off");
      expect((await runWpScanCli(SITE)).status).toBe("error");
    });
    it("without the vulnerability service, theme findings stay open and the rest can close", async () => {
      stdout(JSON.stringify({ stop_time: 1766040000, vuln_api: { error: "quota" } }));
      expect(closes(extended("wpscan", await runWpScanCli(SITE)), IDS)).toEqual(IDS.filter((id) => id !== THEME));
    });
  });

  const DOWN = `<nmaprun><runstats><finished exit="success"/><hosts up="0" down="1" total="1"/></runstats></nmaprun>`;
  const port = (n: number) => `<port protocol="tcp" portid="${n}"><state state="open"/><service name="http"/></port>`;

  it("nmap: a host that looks down was not scanned; a host with nothing open was", async () => {
    const id = ["nmap.dangerous-port:6379"];
    stdout(DOWN);
    expect((await runNmap(SITE)).status).toBe("error");
    stdout(DOWN.replace('up="0"', 'up="1"'));
    expect(closes(extended("nmap", await runNmap(SITE)), id)).toEqual(id);
  });

  it("network exposure: a service nmap never identified stays open", async () => {
    const ids = ["network-exposure.service-eol:openssh", "network-exposure.ssh-weak-algorithm:22", "network-exposure.tls-cert:8443"];
    const run = async (nmapXml: string) => {
      exec.run.mockImplementation(async (bin: string) => {
        if (/naabu/.test(bin)) return { stdout: '{"port":8080}\n{"port":2222}', stderr: "" };
        if (/nmap/.test(bin)) return { stdout: nmapXml, stderr: "" };
        throw Object.assign(new Error("absent"), { code: "ENOENT" });
      });
      return closes(extended("networkExposure", await runNetworkExposure(SITE)), ids);
    };
    expect(await run(DOWN)).toEqual([]);
    expect(await run(`<nmaprun>${port(8080)}</nmaprun>`)).toEqual([]);
    expect(await run(`<nmaprun>${port(8080)}${port(2222)}</nmaprun>`)).toEqual(ids);
  });

  it("testssl: a run cut short can't close anything; a finished one can", () => {
    const ids = ["deep-tls.finding:heartbleed", "deep-tls.weak-cipher-suites"];
    const entries = [{ id: "BEAST", severity: "LOW", finding: "x" }] as Parameters<typeof incompleteChecksFor>[0];
    const result = (clean: boolean) => extended("deepTls", { status: "completed", ...incompleteChecksFor(entries, clean) });
    expect(closes(result(false), ids)).toEqual([]);
    expect(closes(result(true), ids)).toEqual(ids);
  });

  it("badsecrets: an error page isn't the page it needs", async () => {
    const id = ["badsecrets.known-secret:Flask_SignedCookies"];
    stdout("");
    web(() => new Response("", { status: 503 }));
    expect((await runBadsecrets(SITE)).status).toBe("error");
    up();
    expect(closes(extended("badsecrets", await runBadsecrets(SITE)), id)).toEqual(id);
  });
});

describe("tokens and sessions", () => {
  const IDS = [`sessionCheck.session-fixation:${SITE}`, "sessionCheck.idor-indicator:/api/users/1", "sessionCheck.no-rate-limit:/login", "sessionCheck.weak-session-token:sid"];

  it("session checks: a site that never answers is an error", async () => {
    web(() => Promise.reject(new TypeError("fetch failed")));
    expect((await runSessionCheck(SITE)).status).toBe("error");
    web(() => new Response("", { status: 503 }));
    expect((await runSessionCheck(SITE)).status).toBe("error");
  });

  it("session checks: leave open only the paths that didn't answer", async () => {
    web(() => new Response("", { status: 404 }));
    expect(closes(extended("sessionCheck", await runSessionCheck(SITE)), IDS)).toEqual(IDS);
    web((url) => (url.endsWith("/api/users/1") ? new Response("", { status: 504 }) : new Response("", { status: 404 })));
    expect(closes(extended("sessionCheck", await runSessionCheck(SITE)), IDS)).toEqual(IDS.filter((id) => !id.includes("idor")));
  });

  it("JWT analysis: an outage page isn't a site without tokens", async () => {
    web(() => new Response("", { status: 503 }));
    expect((await runJwtAnalysis(SITE)).status).toBe("error");
    web(() => new Response("hello"));
    expect(await runJwtAnalysis(SITE)).toEqual({ status: "completed", findings: [] });
  });
});

describe("the connected repository", () => {
  const repo = (files: Record<string, string | number>) =>
    web((url, init) => {
      if (new URL(url).hostname === "api.osv.dev") return Response.json({ results: (JSON.parse(String(init?.body ?? '{"queries":[]}')) as { queries: unknown[] }).queries.map(() => ({})) });
      if (new URL(url).hostname !== "api.github.com") return new Response("", { status: 404 });
      const name = decodeURIComponent(url.split("/contents/")[1] ?? "");
      if (name === "") return Response.json(Object.keys(files).map((f) => ({ type: "file", name: f })));
      const file = files[name];
      if (typeof file === "number") return new Response("", { status: file });
      if (file === undefined) return new Response("", { status: 404 });
      return name.toLowerCase() === "dockerfile" ? Response.json({ content: Buffer.from(file).toString("base64"), encoding: "base64" }) : new Response(file);
    });
  const IDS = ["dependency-manifest.npm:lodash", "dependency-manifest.pip:django"];
  const LOCK = JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { left: "1.0.0" } }, "node_modules/left": { version: "1.0.0" } } });
  const scanned = async (files: Record<string, string | number>) => {
    repo(files);
    return closes(extended("dependencyManifest", await scanDependencyManifest({ githubRepo: "o/r", githubToken: "t" })), IDS);
  };

  it("an unreadable lockfile holds open its own ecosystem and no other", async () => {
    expect(await scanned({ "package-lock.json": LOCK, "requirements.txt": "flask==3.0.0" })).toEqual(IDS);
    expect(await scanned({ "package-lock.json": 500, "requirements.txt": "flask==3.0.0" })).toEqual([IDS[1]]);
    expect(await scanned({ "package-lock.json": "{ cut off", "requirements.txt": "flask==3.0.0" })).toEqual([IDS[1]]);
    expect(await scanned({ "package-lock.json": 500, "package.json": '{"dependencies":{"left":"1.0.0"}}', "requirements.txt": "flask==3.0.0" })).toEqual([IDS[1]]);
  });

  it("an unreadable lockfile also holds open the findings whose ids name no ecosystem", async () => {
    const ids = ["dependency-manifest.additional-vulnerable:npm", "dependency-manifest.typosquat-risk:lodahs", "dependency-license.copyleft:x", "dependency-license.unknown:y"];
    const scan = async (lock: string | number) => {
      repo({ "package-lock.json": lock, "package.json": '{"dependencies":{"left":"1.0.0"}}' });
      return closes(extended("dependencyManifest", await scanDependencyManifest({ githubRepo: "o/r", githubToken: "t" })), ids);
    };
    expect(await scan(500)).toEqual([]);
    expect(await scan(LOCK)).toEqual(ids);
  });

  it("an unreadable package.json hides nothing the lockfile gave", async () => {
    expect(await scanned({ "package-lock.json": LOCK, "package.json": 500, "requirements.txt": "flask==3.0.0" })).toEqual(IDS);
  });

  it("base images: with no end-of-life data an outdated image stays open", async () => {
    const id = ["docker-base-image.outdated-base:python"];
    repo({ Dockerfile: "FROM python:3.7\n" });
    const result = await scanDockerBaseImage({ githubRepo: "o/r", githubToken: "t" });
    expect(result.status).toBe("completed");
    expect(closes(extended("dockerBaseImage", result), id)).toEqual([]);
  });
});

describe("base checks", () => {
  it("headers: an outage page is an error, and a refusal settles nothing about cookies or CORS", async () => {
    const ids = ["headers.cookie-flags:sid", "headers.cors-wildcard", "headers.info-disclosure"];
    const see = async (status: number) => {
      web(() => new Response("", { status }));
      return closes({ headers: await checkHeaders(SITE) }, ids);
    };
    expect(await see(503)).toEqual([]);
    expect(await see(522)).toEqual([]);
    expect(await see(403)).toEqual([]);
    expect(await see(200)).toEqual(ids);
    expect(await see(404)).toEqual(ids);
  });

  it("breach lookup: HIBP refusing to answer for the domain isn't no breaches", () => {
    const id = ["hibp.domain-breach:Adobe"];
    expect(closes({ hibp: { status: "not_verified" } }, id)).toEqual([]);
    expect(closes({ hibp: { status: "checked", breaches: [] } }, id)).toEqual(id);
  });

  it("browser: a blocked page or a failed probe proves nothing", async () => {
    const ids = ["playwright.dom-xss", "playwright.mixed-content"];
    const see = async () => closes({ playwright: await checkPlaywrightPageLoad(SITE) }, ids);
    expect(await see()).toEqual(ids);
    page.status = 403;
    expect(await see()).toEqual([]);
    Object.assign(page, { status: 200, probeFails: true });
    expect(await see()).toEqual(["playwright.mixed-content"]);
  });

  it("recon: a failed address lookup leaves the Shodan finding open", async () => {
    const id = ["recon.shodan-cves"];
    const see = async (dns: () => Response) => {
      web((url) => (new URL(url).hostname === "cloudflare-dns.com" ? dns() : new URL(url).hostname === "crt.sh" ? Response.json([]) : new Response("", { status: 404 })));
      return closes({ recon: await checkRecon(SITE) }, id);
    };
    expect(await see(() => new Response("", { status: 500 }))).toEqual([]);
    expect(await see(() => Response.json({ Status: 2 }))).toEqual([]);
    expect(await see(() => Response.json({ Status: 0, Answer: [{ type: 1, data: "192.0.2.1" }] }))).toEqual(id);
  });

  it("takeover: hosts past the limit weren't looked at", async () => {
    web(() => new Response("", { status: 404 }));
    const hosts = Array.from({ length: MAX_HOSTS + 20 }, (_, i) => `h${String(i).padStart(3, "0")}.example.com`);
    const result = await checkTakeover(SITE, hosts);
    if (result.status !== "checked") throw new Error(result.status);
    const missed = hosts.filter((h) => result.incompleteChecks?.includes(`takeover.dangling-cname:${h}`));
    expect(missed.length).toBeGreaterThanOrEqual(20);
  }, 30_000);

  it("crawl: site-wide findings stay open when a page never answered, and an error page that stopped leaking closes its own", async () => {
    const ids = ["crawl.header-gap:x-frame-options", "crawl.cookie-flags:sid", "crawl.missing-sri", "crawl.error-disclosure:/about"];
    const see = async (about: () => Response | Promise<Response>) => {
      web((url) => {
        const { pathname } = new URL(url);
        const html = (body: string) => new Response(body, { headers: { "content-type": "text/html" } });
        if (pathname === "/") return html('<a href="/about">a</a><a href="/b">b</a><a href="/c">c</a><a href="/d">d</a>');
        if (pathname === "/about") return about();
        return ["/b", "/c", "/d"].includes(pathname) ? html("hi") : new Response("", { status: 404 });
      });
      return closes({ crawl: await checkCrawl(SITE) }, ids);
    };
    expect(await see(() => new Response("", { status: 522 }))).toEqual([]);
    expect(await see(() => Promise.reject(new TypeError("fetch failed")))).toEqual([]);
    expect(await see(() => new Response("Sorry, something went wrong.", { status: 500, headers: { "content-type": "text/html" } }))).toEqual(ids);
  });

  it("crawl: a page that didn't answer keeps its own findings open, not the other pages'", async () => {
    const ids = ["malware.hidden-iframe:/about", "crawl.mixed-content:/about", "crawl.mixed-content:/contact"];
    const html = (body: string) => new Response(body, { headers: { "content-type": "text/html" } });
    const see = async (about: () => Response | Promise<Response>) => {
      web((url) => {
        const { pathname } = new URL(url);
        if (pathname === "/") return html('<a href="/about">a</a><a href="/contact">c</a><a href="/x">x</a><a href="/y">y</a>');
        if (pathname === "/about") return about();
        return ["/contact", "/x", "/y"].includes(pathname) ? html("hi") : new Response("", { status: 404 });
      });
      return closes({ crawl: await checkCrawl(SITE) }, ids);
    };
    expect(await see(() => html("hi"))).toEqual(ids);
    expect(await see(() => new Response("", { status: 404 }))).toEqual(ids); // gone
    for (const broken of [() => Promise.reject(new TypeError("fetch failed")), () => new Response("", { status: 500 }), () => new Response("", { status: 403 }), () => new Response("", { status: 522 })]) {
      expect(await see(broken)).toEqual(["crawl.mixed-content:/contact"]);
    }
  });
});
