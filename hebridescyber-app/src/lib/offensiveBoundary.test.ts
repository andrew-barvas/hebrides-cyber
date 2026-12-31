// @vitest-environment node
// X1, "prove the boundary": in an engagement run, a host outside the signed
// scope is never handed to a tool or contacted, however it was discovered.
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { EngagementScopeFacts } from "./exploitability/scope/scopeGuard";

const m = vi.hoisted(() => ({ exec: vi.fn(), facts: vi.fn(), write: vi.fn(), read: vi.fn(), cert: vi.fn(), cname: vi.fn() }));
vi.mock("./scanners/tls", () => ({ readCertificate: m.cert }));
vi.mock("node:dns/promises", () => {
  const dns = { resolveCname: m.cname, resolve4: vi.fn() };
  return { ...dns, default: dns };
});
vi.mock("./execTool", () => ({ execTool: m.exec }));
vi.mock("./audit", () => ({ logAuditEvent: vi.fn() }));
// No speed limit here; testPace.test.ts and offensiveWatchdog.test.ts cover runs with one.
vi.mock("./limitedTest", () => ({ limitedTestOn: async () => ({ ok: true, test: null }) }));
vi.mock("./exploitability/load", () => ({ loadEngagementScopeFacts: m.facts }));
vi.mock("node:fs/promises", async (original) => {
  const real = await original<typeof import("node:fs/promises")>();
  const mocked = { ...real, writeFile: m.write, readFile: m.read, unlink: vi.fn().mockResolvedValue(undefined) };
  return { ...mocked, default: mocked };
});

import { runOffensiveScan } from "./offensiveWatchdog";
import { runEasmDiscovery } from "./easmDiscovery";
import { runHttpProbe } from "./scanners/hostProbe";
import { checkSubdomainCerts } from "./scanners/subdomainCerts";
import { checkTakeover } from "./scanners/takeover";
import { checkApiSpecInjection } from "./scanners/apiSpec";
import { HaltController, assertNotHalted, hostAllowedInRun, runWithHalt } from "./toolHalt";
import { runCairn } from "../worker/tools/cairn";
import { runSessionCheck } from "../worker/tools/sessionCheck";
import { runStrix } from "../worker/tools/strix";
import { pagedAnswer } from "./threatWatch/testDb";

/** The hosts the customer has marked as not to be tested, or null when that can't be read. */
let offLimits: string[] | null = [];
const admin = {
  from: (table: string) => {
    if (table !== "assets") throw new Error(`unexpected table ${table}`);
    const q = { select: () => q, eq: () => q, in: () => (offLimits ? pagedAnswer(offLimits.map((asset_key) => ({ asset_key, ownership_mark: "excluded" }))) : pagedAnswer(null, { message: "down" })) };
    return q;
  },
} as unknown as SupabaseClient;
const TARGET = "https://shop.example.com/";
const job = { id: "job-1", owner: "owner-1", target_url: TARGET };
const allowed = async () => ({ allowed: true as const, engagementId: "eng-1" });
const engagement = { id: "eng-1", owner: "owner-1", state: "in_window", windowStart: "2020-01-01T00:00:00Z", windowEnd: "2099-01-01T00:00:00Z", expiresAt: "2099-01-01T00:00:00Z", testingWindows: [], paused: false, scanProfile: "offensive" } as const;
const signed = { revoked_at: null, expires_at: null, engagement_id: "eng-1" };
const scope = (hosts: [string, boolean][], over: Partial<EngagementScopeFacts> = {}): EngagementScopeFacts => ({ lookupFailed: false, engagement, scopeHosts: hosts.map(([host, included]) => ({ host, included })), domainVerified: true, authorization: signed, ...over });
const inRun = <T>(run: () => Promise<T>, engagementId: string | null = "eng-1") => runOffensiveScan(admin, job, "scan-1", engagementId, run, { check: engagementId ? allowed : async () => ({ allowed: true, engagementId: null }) });

beforeEach(() => {
  m.exec.mockReset().mockResolvedValue({ stdout: "", stderr: "" });
  m.write.mockReset().mockResolvedValue(undefined);
  m.read.mockReset().mockRejectedValue(new Error("no file"));
  m.cert.mockReset().mockImplementation(async (host: string) => ({ host, subject: host, subjectAltNames: [host], issuer: "CA", validTo: "Dec  1 00:00:00 2027 GMT", daysUntilExpiry: 60, fingerprint: host, trustProblem: null }));
  m.cname.mockReset().mockRejectedValue(Object.assign(new Error("none"), { code: "ENODATA" }));
  m.facts.mockReset().mockResolvedValue(scope([["shop.example.com", true], ["api.example.com", true], ["mail.example.com", false]]));
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
});

describe("which hosts an engagement run may touch", () => {
  it("is the signed scope, with exclusions winning", async () => {
    m.facts.mockResolvedValue(scope([["shop.example.com", true], ["api.example.com", true], ["api.example.com", false]]));
    await inRun(async () => {
      expect(hostAllowedInRun("shop.example.com")).toBe(true);
      expect(hostAllowedInRun("api.example.com")).toBe(false);
      expect(hostAllowedInRun("other.example.com")).toBe(false);
    });
    expect(m.facts).toHaveBeenCalledWith(admin, "eng-1", "shop.example.com");
  });

  it("leaves out a signed host the customer has since put off limits, and doesn't start when that can't be read", async () => {
    m.facts.mockResolvedValue(scope([["shop.example.com", true], ["api.example.com", true], ["pay.example.com", true]]));
    try {
      offLimits = ["pay.example.com"];
      await inRun(async () => expect(["shop.example.com", "api.example.com", "pay.example.com"].map(hostAllowedInRun)).toEqual([true, true, false]));
      offLimits = null;
      const run = vi.fn();
      await expect(inRun(run)).rejects.toThrow(/could not be re-checked/);
      expect(run).not.toHaveBeenCalled();
    } finally {
      offLimits = [];
    }
  });

  it.each([
    ["the scope can't be read", scope([["api.example.com", true]], { lookupFailed: true })],
    ["the engagement is someone else's", scope([["shop.example.com", true]], { engagement: { ...engagement, owner: "someone-else" } })],
    ["the target isn't on the list", scope([["api.example.com", true]])],
  ])("doesn't start when %s", async (_name, facts) => {
    m.facts.mockResolvedValue(facts);
    const run = vi.fn();
    await expect(inRun(run)).rejects.toThrow(/could not be re-checked/);
    expect(run).not.toHaveBeenCalled();
  });

  /** Facts that differ for api.example.com, since proof and authorisation belong to each host. */
  const apiHas = (over: Partial<EngagementScopeFacts>) => m.facts.mockImplementation(async (_a, _e, host) => scope([["shop.example.com", true], ["api.example.com", true]], host === "api.example.com" ? over : {}));

  it.each([
    ["has no proof of ownership now", { domainVerified: false }],
    ["has no authorisation of its own", { authorization: null }],
    ["has one signed for another engagement", { authorization: { ...signed, engagement_id: "eng-2" } }],
    ["has one that has run out", { authorization: { ...signed, expires_at: "2020-01-01T00:00:00Z" } }],
    ["can't be read", { lookupFailed: true }],
  ])("leaves out a listed host that %s", async (_why, over) => {
    apiHas(over);
    await inRun(async () => expect(["shop.example.com", "api.example.com"].map(hostAllowedInRun)).toEqual([true, false]));
  });

  it("stops the run when another host on the list stops passing part-way", async () => {
    apiHas({});
    const run = runOffensiveScan(admin, job, "scan-1", "eng-1", async () => {
      apiHas({ domainVerified: false });
      for (let i = 0; i < 100; i++) {
        await new Promise((r) => setTimeout(r, 10));
        assertNotHalted();
      }
    }, { check: allowed, intervalMs: 30 });
    await expect(run).rejects.toThrow(/one of the hosts.*domain_not_verified/);
  });

  it("doesn't limit discovery for an authorisation with no engagement, which has no host list", async () => {
    await inRun(async () => expect(hostAllowedInRun("other.example.com")).toBe(true), null);
    expect(m.facts).not.toHaveBeenCalled();
  });
});

describe("hosts found during the run", () => {
  it("only probes the ones in scope, and says the rest weren't looked at, so their findings aren't closed", async () => {
    const result = await inRun(() => runHttpProbe(TARGET, ["api.example.com", "mail.example.com", "forgotten.example.com"]));
    const args = m.exec.mock.calls[0][1] as string[];
    expect(args[args.indexOf("-u") + 1]).toBe(`${TARGET},api.example.com`);
    expect(result).toMatchObject({ status: "completed", incompleteChecks: ["http-probe.live", "http-probe.live-additional"] });
  });

  it("probes them all, as before, in an ordinary scan", async () => {
    const result = await runHttpProbe(TARGET, ["api.example.com", "mail.example.com"]);
    const args = m.exec.mock.calls[0][1] as string[];
    expect(args[args.indexOf("-u") + 1]).toBe(`${TARGET},api.example.com,mail.example.com`);
    expect(result).not.toHaveProperty("incompleteChecks");
  });
});

describe("other checks that contact discovered hosts", () => {
  const found = ["api.example.com", "mail.example.com", "forgotten.example.com"];

  it("reads certificates only from hosts in scope, and keeps the others' findings open", async () => {
    const entries = found.map((name) => ({ name, notBefore: "2026-01-01" })) as never;
    const result = await inRun(() => checkSubdomainCerts(TARGET, entries));
    expect(m.cert.mock.calls.map((c) => c[0])).toEqual(["api.example.com"]);
    expect(result).toMatchObject({ incompleteChecks: ["subdomain-certs.expired", "subdomain-certs.expiring"] });

    m.cert.mockClear();
    m.facts.mockResolvedValue(scope([["shop.example.com", true]]));
    const none = await inRun(() => checkSubdomainCerts(TARGET, entries));
    expect(m.cert).not.toHaveBeenCalled();
    expect(none).toMatchObject({ status: "not_applicable", incompleteChecks: ["subdomain-certs.expired", "subdomain-certs.expiring"] });
    expect(await checkSubdomainCerts(TARGET, entries)).not.toHaveProperty("incompleteChecks");
    expect(m.cert).toHaveBeenCalledTimes(3);
  });

  it("looks for abandoned DNS records only on hosts in scope", async () => {
    const result = await inRun(() => checkTakeover(TARGET, found));
    expect([...new Set(m.cname.mock.calls.map((c) => c[0]))].sort()).toEqual(["api.example.com", "shop.example.com"]);
    expect(result).toMatchObject({ status: "checked", hostsChecked: 2, incompleteChecks: ["takeover.dangling-cname"] });
    expect(await checkTakeover(TARGET, found)).not.toHaveProperty("incompleteChecks");
  });

  it("contacts no newly discovered host, and registers only those in scope", async () => {
    const asked: string[] = [];
    vi.stubGlobal("fetch", async (url: string) => {
      const { hostname } = new URL(url);
      if (hostname === "crt.sh") return new Response(JSON.stringify(found.map((name_value) => ({ name_value, not_before: "2026-01-01" }))));
      asked.push(hostname);
      return new Response(null, { status: 200 });
    });
    const saved: string[] = [];
    const db = { from: () => ({ select: () => ({ eq: () => ({ like: () => pagedAnswer([]) }) }), upsert: async (row: { hostname?: string }) => (row.hostname && saved.push(row.hostname), { error: null }) }) } as unknown as SupabaseClient;
    await inRun(() => runEasmDiscovery(db, "owner-1", "example.com", { targetUrl: TARGET }));
    expect(asked).toEqual([]);
    expect(saved).toEqual(["api.example.com"]);
  });
});

describe("the autonomous tools", () => {
  const outside = "https://other.example.com/";

  it.each([["strix", runStrix], ["cairn", runCairn]] as const)("%s refuses a host outside the run, starting nothing and writing nothing", async (_name, tool) => {
    const result = await inRun<unknown>(() => tool(outside));
    expect(result).toMatchObject({ status: "error", findings: [], note: expect.stringContaining("outside this run's agreed scope") });
    expect(m.exec).not.toHaveBeenCalled();
    expect(m.write).not.toHaveBeenCalled();
  });

  it("are handed exactly the agreed target and no other host", async () => {
    await inRun(async () => {
      await runStrix(TARGET);
      await runCairn(TARGET);
    });
    const [strix, cairn] = m.exec.mock.calls as [string, string[]][];
    expect(strix[0]).toBe("strix");
    expect(strix[1].filter((a) => a.includes("://"))).toEqual([TARGET]);
    expect(cairn[0]).toBe("cairn");
    expect(cairn[1].some((a) => a.includes("://"))).toBe(false);
    expect(JSON.parse(m.write.mock.calls[0][1] as string)).toMatchObject({ target: TARGET });
  });
});

describe("what the autonomous tools are given and what is kept", () => {
  it("get their own key and nothing else secret from the worker", async () => {
    vi.stubEnv("SUPABASE_SERVICE_ROLE_KEY", "service-role");
    vi.stubEnv("GITHUB_APP_PRIVATE_KEY", "pem");
    vi.stubEnv("STRIX_LLM_API_KEY", "llm");
    await runStrix(TARGET);
    await runCairn(TARGET);
    const [strixEnv, cairnEnv] = m.exec.mock.calls.map((c) => (c[2] as { env?: Record<string, string> }).env);
    for (const env of [strixEnv, cairnEnv]) {
      expect(env).toBeDefined();
      expect(env).not.toHaveProperty("SUPABASE_SERVICE_ROLE_KEY");
      expect(env).not.toHaveProperty("GITHUB_APP_PRIVATE_KEY");
      expect(Object.keys(env!).some((k) => k.toUpperCase() === "PATH")).toBe(true);
    }
    expect(strixEnv).toMatchObject({ STRIX_API_KEY: "llm" });
    expect(Object.values(cairnEnv!)).not.toContain("llm");
  });

  it("have results about any other host dropped", async () => {
    m.read.mockImplementation(async (file: string) => {
      const at = ["https://shop.example.com/a", "https://other.example.com/b", "/relative"];
      return file.includes("strix") ? at.map((matched_at) => JSON.stringify({ title: matched_at, matched_at })).join("\n") : JSON.stringify(at.map((endpoint) => ({ title: endpoint, endpoint })));
    });
    const kept = ["https://shop.example.com/a", "/relative"];
    await inRun(async () => {
      expect((await runStrix(TARGET)).findings.map((f) => f.title)).toEqual(kept);
      expect((await runCairn(TARGET)).findings.map((f) => f.title)).toEqual(kept);
    });
  });
});

describe("requests we send ourselves", () => {
  const spec = { openapi: "3.0.0", paths: { "/a": { get: { parameters: [{ name: "q", in: "query" }, { name: "r", in: "query" }] } }, "/b": { get: { parameters: [{ name: "q", in: "query" }] } } } };
  const specDb = () => {
    const b: Record<string, unknown> = {};
    for (const k of ["from", "select", "eq"]) b[k] = () => b;
    b.order = async () => ({ data: [{ spec_content: spec, target_url: TARGET }], error: null });
    return b as unknown as SupabaseClient;
  };

  it.each([
    ["API injection checks", () => checkApiSpecInjection(TARGET, specDb(), "owner-1")],
    ["login and session checks", () => runSessionCheck(TARGET)],
  ])("%s send nothing more once the run is stopped", async (_name, check) => {
    const controller = new HaltController();
    const send = vi.fn(async () => {
      controller.halt("customer pressed stop");
      return new Response("", { status: 401 });
    });
    vi.stubGlobal("fetch", send);
    await runWithHalt(controller, async () => {
      await check().catch(() => undefined);
    });
    // Checks that run side by side may each have one request in flight at the stop.
    expect(send.mock.calls.length).toBeGreaterThan(0);
    expect(send.mock.calls.length).toBeLessThanOrEqual(4);
  });
});
