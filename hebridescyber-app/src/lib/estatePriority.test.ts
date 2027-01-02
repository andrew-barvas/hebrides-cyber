import { describe, it, expect, vi } from "vitest";

// These cover what runs with active testing on; activeTesting.test.ts covers it off.
vi.mock("@/lib/activeTesting", async (original) => ({ ...(await original<typeof import("@/lib/activeTesting")>()), activeTestingEnabled: () => true }));
import type { SupabaseClient } from "@supabase/supabase-js";
import type { FindingRow, HostDetail } from "./findingsView";
import {
  buildHostSignals,
  buildTargetContexts,
  CRITICALITY_MULTIPLIER,
  DEFAULT_TARGET_CONTEXT,
  explainFactors,
  loadTargetContexts,
  mergeRegisterContexts,
  rankFindings,
  recheckedByCurrentProfile,
  scoreFinding,
  exploitabilityMultiplier,
  type HostSignals,
  type TargetContext,
} from "./estatePriority";
import { pagedAnswer } from "./threatWatch/testDb";

const row = (over: Partial<FindingRow> = {}): FindingRow => ({
  key: "a.example headers.hsts", host: "a.example", checkId: "headers.hsts", checkBase: "headers.hsts", category: "headers",
  severity: "medium", title: "Missing HSTS", detail: null, firstSeenAt: "2026-09-01T00:00:00Z", ageDays: 30, slaState: null, slaDueAt: null,
  knownExploited: false, ransomware: false, epss: null, cvssScore: null, cveIds: [], scanId: "s1", triage: null, exploitabilityAssessment: null, ...over,
});

const noSignals: HostSignals = { live: false, waf: null };
const ctx = (over: Partial<TargetContext> = {}): TargetContext => ({ ...DEFAULT_TARGET_CONTEXT, ...over });
const labels = (r: ReturnType<typeof scoreFinding>) => r.factors.map((f) => f.key);

describe("scoreFinding", () => {
  it("is riskScore's penalty alone for a normal, unknown-signal site", () => {
    const r = scoreFinding(row({ severity: "high" }), DEFAULT_TARGET_CONTEXT, undefined);
    expect(r).toMatchObject({ base: 15, score: 15 });
    expect(labels(r)).toEqual(["severity"]);
  });

  it("weights by criticality both ways", () => {
    expect(scoreFinding(row({ severity: "high" }), ctx({ criticality: "high" }), noSignals).score).toBe(15 * CRITICALITY_MULTIPLIER.high);
    expect(scoreFinding(row({ severity: "high" }), ctx({ criticality: "low" }), noSignals).score).toBe(9);
  });

  it("names the port of a service open to the internet, wherever the check keeps it", () => {
    const said = (checkId: string) => explainFactors(scoreFinding(row({ severity: "high", checkId, checkBase: checkId.split(":")[0] }), DEFAULT_TARGET_CONTEXT, undefined).factors);
    expect(said("ports.risky-port:3389")).toContain("3389");
    expect(said("network-exposure.service-cve:22:CVE-2024-6387")).toContain("22");
    expect(said("ai-tools.no-sign-in:ollama:11434")).toContain("11434");
  });

  it("explains KEV and criticality in plain English", () => {
    const r = scoreFinding(row({ severity: "high", knownExploited: true }), ctx({ criticality: "high" }), noSignals);
    expect(explainFactors(r.factors)).toBe("High severity, KEV listed, on a high-criticality site");
    expect(r.base).toBe(22.5);
    expect(r.score).toBe(33.8);
  });

  it("names ransomware use and EPSS, and EPSS only when not KEV", () => {
    expect(explainFactors(scoreFinding(row({ severity: "critical", knownExploited: true, ransomware: true, epss: 0.9 }), DEFAULT_TARGET_CONTEXT, undefined).factors)).toBe(
      "Critical severity, KEV listed and used in ransomware"
    );
    expect(explainFactors(scoreFinding(row({ epss: 0.62 }), DEFAULT_TARGET_CONTEXT, undefined).factors)).toBe(
      "Medium severity, 62% chance of exploitation (EPSS)"
    );
    // Below 10% EPSS is not worth a clause.
    expect(labels(scoreFinding(row({ epss: 0.05 }), DEFAULT_TARGET_CONTEXT, undefined))).toEqual(["severity"]);
  });

  it("mentions CVSS only when it outranks the stated severity", () => {
    expect(explainFactors(scoreFinding(row({ cvssScore: 9.8 }), DEFAULT_TARGET_CONTEXT, undefined).factors)).toBe("Medium severity, CVSS 9.8");
    expect(scoreFinding(row({ cvssScore: 9.8 }), DEFAULT_TARGET_CONTEXT, undefined).base).toBe(30);
    expect(labels(scoreFinding(row({ severity: "high", cvssScore: 7.5 }), DEFAULT_TARGET_CONTEXT, undefined))).toEqual(["severity"]);
  });

  it("raises an internet-facing service and names its port", () => {
    const r = scoreFinding(
      row({ checkId: "network-exposure.open-port:3389", checkBase: "network-exposure.open-port", category: "network-exposure", severity: "high" }),
      DEFAULT_TARGET_CONTEXT,
      undefined
    );
    expect(r.score).toBe(19.5);
    expect(explainFactors(r.factors)).toBe("High severity, on an internet-facing service (port 3389)");
    const shodan = scoreFinding(row({ checkId: "recon.shodan-cves", checkBase: "recon.shodan-cves", category: "recon" }), DEFAULT_TARGET_CONTEXT, undefined);
    expect(shodan.factors.find((f) => f.key === "internet_facing")?.label).toBe("on an internet-facing service");
  });

  it("lowers non-production sites but leaves production and unstated alone", () => {
    expect(explainFactors(scoreFinding(row(), ctx({ environment: "staging" }), undefined).factors)).toBe("Medium severity, on a staging site");
    expect(scoreFinding(row(), ctx({ environment: "staging" }), undefined).score).toBe(5.6);
    expect(scoreFinding(row(), ctx({ environment: "production" }), undefined).score).toBe(7);
    expect(scoreFinding(row(), ctx({ environment: null }), undefined).score).toBe(7);
  });

  it("raises a confirmed-live host and never lowers an unconfirmed one", () => {
    expect(scoreFinding(row(), DEFAULT_TARGET_CONTEXT, { live: true, waf: null }).score).toBe(7.7);
    expect(scoreFinding(row(), DEFAULT_TARGET_CONTEXT, { live: false, waf: null }).score).toBe(7);
  });

  it("discounts web-attack findings behind a WAF, but not KEV and not header findings", () => {
    const xss = row({ checkId: "zap.xss:1", checkBase: "zap.xss", category: "zap", severity: "critical" });
    const waf: HostSignals = { live: false, waf: "Cloudflare" };
    const r = scoreFinding(xss, DEFAULT_TARGET_CONTEXT, waf);
    expect(r.score).toBe(25.5);
    expect(explainFactors(r.factors)).toBe("Critical severity, behind a WAF (Cloudflare)");
    expect(labels(scoreFinding({ ...xss, knownExploited: true }, DEFAULT_TARGET_CONTEXT, waf))).not.toContain("waf");
    expect(labels(scoreFinding(row(), DEFAULT_TARGET_CONTEXT, waf))).not.toContain("waf");
  });

  it("scores info findings zero (nothing to fix)", () => {
    expect(scoreFinding(row({ severity: "info" }), ctx({ criticality: "high" }), { live: true, waf: null }).score).toBe(0);
  });
});

describe("rankFindings", () => {
  it("ranks a high-criticality medium above a normal-criticality one, and drops triaged and info", () => {
    const rows = [
      row({ key: "a h", host: "a.example" }),
      row({ key: "b h", host: "b.example" }),
      row({ key: "c h", host: "c.example", severity: "critical", triage: { state: "accepted_risk", reason: "x", expiresAt: null } }),
      row({ key: "d h", host: "d.example", severity: "info" }),
    ];
    const ranked = rankFindings(rows, new Map([["b.example", ctx({ criticality: "high" })]]), new Map());
    expect(ranked.map((r) => [r.host, r.priority.rank])).toEqual([
      ["b.example", 1],
      ["a.example", 2],
    ]);
    expect(ranked[0].priority.reason).toBe("Medium severity, on a high-criticality site");
  });

  it("lets a KEV high on an important site beat a plain critical on a low one", () => {
    const ranked = rankFindings(
      [
        row({ key: "x", host: "brochure.example", severity: "critical" }),
        row({ key: "y", host: "shop.example", severity: "high", knownExploited: true }),
      ],
      new Map([
        ["brochure.example", ctx({ criticality: "low" })],
        ["shop.example", ctx({ criticality: "high" })],
      ]),
      new Map()
    );
    expect(ranked.map((r) => r.host)).toEqual(["shop.example", "brochure.example"]);
    expect(ranked[1].priority).toMatchObject({ score: 18, base: 30 });
  });

  it("breaks score ties with the usual severity/age order, so the list is stable", () => {
    const ranked = rankFindings(
      [row({ key: "young", host: "a.example", ageDays: 1 }), row({ key: "old", host: "b.example", ageDays: 90 })],
      new Map(),
      new Map()
    );
    expect(ranked.map((r) => r.key)).toEqual(["old", "young"]);
  });

  it("keeps every findingsView field on the ranked rows", () => {
    const [r] = rankFindings([row({ scanId: "scan-9" })], new Map(), new Map());
    expect(r).toMatchObject({ scanId: "scan-9", checkId: "headers.hsts", priority: { rank: 1 } });
  });
});

describe("buildHostSignals", () => {
  const detail = (findings: HostDetail["findings"]): HostDetail => ({ scanId: "s", findings });

  it("reads the WAF name and HTTP evidence from a host's latest scan", () => {
    const s = buildHostSignals(
      new Map([
        ["a.example", detail([{ checkId: "whatwaf.waf-detected", title: "[WhatWaf] WAF detected: Cloudflare" }, { checkId: "headers.hsts-missing" }])],
        ["b.example", detail([{ checkId: "whatwaf.no-waf", title: "[WhatWaf] No Web Application Firewall detected" }, { checkId: "dns.spf-missing" }])],
      ])
    );
    expect(s.get("a.example")).toEqual({ live: true, waf: "Cloudflare" });
    // No WAF and no HTTP evidence: unknown, so nothing to boost or discount.
    expect(s.get("b.example")).toEqual({ live: false, waf: null });
  });

  it("marks a sibling host live from another scan's httpx finding", () => {
    const s = buildHostSignals(new Map([["example.com", detail([{ checkId: "http-probe.live:Admin.Example.com" }])]]));
    expect(s.get("admin.example.com")).toEqual({ live: true, waf: null });
    expect(s.get("example.com")).toEqual({ live: false, waf: null });
  });

  it("tolerates a WAF finding without a name and findings without a checkId", () => {
    const s = buildHostSignals(new Map([["a.example", detail([{ checkId: "whatwaf.waf-detected" }, { title: "untagged" }])]]));
    expect(s.get("a.example")?.waf).toBe("detected");
  });
});

describe("buildTargetContexts", () => {
  it("maps target URLs to hosts and sanitises unknown values to the defaults", () => {
    const m = buildTargetContexts([
      { target_url: "https://Shop.Example/", criticality: "high", environment: "production" },
      { target_url: "https://dev.example", criticality: "extreme", environment: "prod" },
      { target_url: "not a url", criticality: "high" },
      { target_url: "https://old.example" },
    ]);
    expect(m.get("shop.example")).toEqual({ criticality: "high", environment: "production" });
    expect(m.get("dev.example")).toEqual({ criticality: "normal", environment: null });
    expect(m.get("old.example")).toEqual(DEFAULT_TARGET_CONTEXT);
    expect(m.size).toBe(3);
  });

  it("takes the higher criticality when two rows share a host", () => {
    const m = buildTargetContexts([
      { target_url: "http://a.example", criticality: "high", environment: "staging" },
      { target_url: "https://a.example", criticality: "low" },
      { target_url: "https://b.example", criticality: "low" },
      { target_url: "http://b.example", criticality: "normal" },
    ]);
    expect(m.get("a.example")).toEqual({ criticality: "high", environment: "staging" });
    expect(m.get("b.example")?.criticality).toBe("normal");
  });
});

describe("loadTargetContexts", () => {
  type Result = { data: Array<Record<string, unknown>> | null; error: { code?: string; message: string } | null };
  const client = (targets: Result, register: Result = { data: [], error: null }) => {
    const eq = vi.fn(() => pagedAnswer(targets.data, targets.error));
    const select = vi.fn(() => ({ eq }));
    const not = vi.fn(() => pagedAnswer(register.data, register.error));
    const registerChain: { eq: ReturnType<typeof vi.fn>; not: typeof not } = { eq: vi.fn(() => registerChain), not };
    const registerSelect = vi.fn(() => registerChain);
    const from = vi.fn((table: string) => (table === "assets" ? { select: registerSelect } : { select }));
    return { client: { from } as unknown as SupabaseClient, select, eq, registerSelect, registerChain, not };
  };

  it("reads the caller's own targets", async () => {
    const c = client({ data: [{ target_url: "https://a.example", criticality: "high", environment: null }], error: null });
    const r = await loadTargetContexts(c.client, "o1");
    expect(c.select).toHaveBeenCalledWith("id, target_url, criticality, environment, scan_profile");
    expect(c.eq).toHaveBeenCalledWith("owner", "o1");
    expect(r).toMatchObject({ available: true, complete: true });
    expect(r.contexts.get("a.example")?.criticality).toBe("high");
  });

  it("reads only person-set web-host context from the register, for the same owner", async () => {
    const c = client(
      { data: [{ target_url: "https://a.example", criticality: "high", environment: null, scan_profile: "safe" }], error: null },
      { data: [{ asset_key: "a.example", criticality: "low", environment: "staging", context_updated_at: "2026-12-14T00:00:00Z" }, { asset_key: "dev.a.example", criticality: "high", environment: null, context_updated_at: "2026-12-14T00:00:00Z" }], error: null }
    );
    const r = await loadTargetContexts(c.client, "o1");
    expect(c.registerChain.eq).toHaveBeenCalledWith("owner", "o1");
    expect(c.registerChain.eq).toHaveBeenCalledWith("kind", "web_host");
    expect(c.not).toHaveBeenCalledWith("context_updated_at", "is", null);
    expect(r).toMatchObject({ available: true, complete: true });
    expect(r.contexts.get("a.example")).toEqual({ criticality: "low", environment: "staging", profiles: ["safe"] });
    expect(r.contexts.get("dev.a.example")).toEqual({ criticality: "high", environment: null });
  });

  it("falls back to monitored targets before the register's migration, still complete", async () => {
    const c = client({ data: [{ target_url: "https://a.example", criticality: "high" }], error: null }, { data: null, error: { code: "42P01", message: "x" } });
    const r = await loadTargetContexts(c.client, "o1");
    expect(r).toMatchObject({ available: true, complete: true });
    expect(r.contexts.get("a.example")?.criticality).toBe("high");
  });

  it("marks a failed register read incomplete but keeps the monitored targets' context", async () => {
    const c = client({ data: [{ target_url: "https://a.example", criticality: "high" }], error: null }, { data: null, error: { code: "500", message: "boom" } });
    const r = await loadTargetContexts(c.client, "o1");
    expect(r).toMatchObject({ available: true, complete: false });
    expect(r.contexts.get("a.example")?.criticality).toBe("high");
  });

  it("treats a missing column as before-067: unavailable but complete", async () => {
    const r = await loadTargetContexts(client({ data: null, error: { code: "42703", message: "x" } }).client, "o1");
    expect(r).toMatchObject({ available: false, complete: true });
    expect(r.contexts.size).toBe(0);
  });

  it("marks any other failure incomplete rather than pretending every site is normal", async () => {
    const r = await loadTargetContexts(client({ data: null, error: { code: "500", message: "boom" } }).client, "o1");
    expect(r).toMatchObject({ available: true, complete: false });
  });
});

describe("mergeRegisterContexts", () => {
  const targets = buildTargetContexts([
    { target_url: "https://a.example", criticality: "high", environment: "production", scan_profile: "safe" },
  ]);

  it("ignores register rows nobody has edited, so back-filled values never move a rank", () => {
    const m = mergeRegisterContexts(targets, [
      { asset_key: "a.example", criticality: "low", environment: null, context_updated_at: null },
      { asset_key: "sub.a.example", criticality: "high", environment: null, context_updated_at: null },
    ]);
    expect(m).toEqual(targets);
  });

  it("lets a person's edit replace the site's value and give a subdomain its own", () => {
    const m = mergeRegisterContexts(targets, [
      { asset_key: "a.example", criticality: "normal", environment: "staging", context_updated_at: "2026-12-14T00:00:00Z" },
      { asset_key: "sub.a.example", criticality: "high", environment: null, context_updated_at: "2026-12-14T00:00:00Z" },
    ]);
    expect(m.get("a.example")).toEqual({ criticality: "normal", environment: "staging", profiles: ["safe"] });
    expect(m.get("sub.a.example")).toEqual({ criticality: "high", environment: null });
  });

  it("reads unknown values as the defaults", () => {
    const m = mergeRegisterContexts(new Map(), [{ asset_key: "x.example", criticality: "extreme", environment: "moon", context_updated_at: "2026-12-14T00:00:00Z" }]);
    expect(m.get("x.example")).toEqual({ criticality: "normal", environment: null });
  });
});

describe("exploitabilityMultiplier", () => {
  const rating = (score: number, confidence: "high" | "medium" | "low" = "medium", band: "likely" | "plausible" | "theoretical" = "likely", nonIntrusive = false) => ({ score, band, confidence, nonIntrusive, modelVersion: "exp-v1" });

  it("runs 0.7 to 1.3 across the score, and an unrated finding doesn't move", () => {
    expect(exploitabilityMultiplier(row({ exploitabilityAssessment: rating(0) }))).toBe(0.7);
    expect(exploitabilityMultiplier(row({ exploitabilityAssessment: rating(50) }))).toBe(1);
    expect(exploitabilityMultiplier(row({ exploitabilityAssessment: rating(100) }))).toBe(1.3);
    expect(exploitabilityMultiplier(row())).toBe(1);
  });

  it("never ranks down on a low-confidence rating or a KEV listing, but can rank up", () => {
    expect(exploitabilityMultiplier(row({ exploitabilityAssessment: rating(10, "low") }))).toBe(1);
    expect(exploitabilityMultiplier(row({ knownExploited: true, exploitabilityAssessment: rating(10) }))).toBe(1);
    expect(exploitabilityMultiplier(row({ exploitabilityAssessment: rating(100, "low") }))).toBe(1.3);
  });

  it("adds a factor that applies to the score and reads assessed for a non-intrusive scan", () => {
    const plain = scoreFinding(row({ severity: "high" }), DEFAULT_TARGET_CONTEXT, undefined);
    const raised = scoreFinding(row({ severity: "high", exploitabilityAssessment: rating(100, "medium", "likely", true) }), DEFAULT_TARGET_CONTEXT, undefined);
    expect(raised.score).toBe(Math.round(plain.score * 1.3 * 10) / 10);
    expect(raised.factors.at(-1)).toEqual({ key: "exploitability", label: "exploitability assessed likely", multiplier: 1.3 });
  });

  it("adds no factor when the rating leaves the finding where it was", () => {
    const r = scoreFinding(row({ exploitabilityAssessment: rating(50) }), DEFAULT_TARGET_CONTEXT, undefined);
    expect(labels(r)).not.toContain("exploitability");
  });
});

describe("findings from tools the site's current profile no longer runs (audit M6)", () => {
  it("only certainly-stale findings count as not re-checked", () => {
    expect(recheckedByCurrentProfile("sqlmap", ["exposure"])).toBe(false);
    expect(recheckedByCurrentProfile("sqlmap", ["api"])).toBe(true);
    expect(recheckedByCurrentProfile("zap", ["exposure"])).toBe(true);
    expect(recheckedByCurrentProfile("base", ["exposure"])).toBe(true);
    expect(recheckedByCurrentProfile("extended", ["exposure"])).toBe(true);
    expect(recheckedByCurrentProfile(undefined, ["exposure"])).toBe(true);
    expect(recheckedByCurrentProfile("sqlmap", undefined)).toBe(true);
    expect(recheckedByCurrentProfile("sqlmap", ["exposure", "api"])).toBe(true);
  });

  it("leaves them out of the ranking, so they never top the fix-first list or a Lookout report", () => {
    const stale = row({ key: "a.example sqlmap.injection", checkId: "sqlmap.injection", checkBase: "sqlmap.injection", category: "sqlmap", severity: "critical", title: "SQL injection", source: "sqlmap" });
    const current = row({ source: "base" });
    const targets = buildTargetContexts([{ target_url: "https://a.example", scan_profile: "exposure" }]);
    expect(targets.get("a.example")?.profiles).toEqual(["exposure"]);
    expect(rankFindings([stale, current], targets, new Map()).map((r) => r.key)).toEqual(["a.example headers.hsts"]);
    // With no profile on record nothing is hidden.
    expect(rankFindings([stale, current], new Map(), new Map()).map((r) => r.key)).toEqual(["a.example sqlmap.injection", "a.example headers.hsts"]);
  });

  it("keeps every profile when one site has several targets, and ignores unknown values", () => {
    const t = buildTargetContexts([
      { target_url: "https://a.example", scan_profile: "exposure", criticality: "high" },
      { target_url: "https://a.example/app", scan_profile: "full" },
      { target_url: "https://b.example", scan_profile: "nonsense" },
    ]);
    expect(t.get("a.example")).toMatchObject({ criticality: "high", profiles: ["exposure", "full"] });
    expect(t.get("b.example")?.profiles).toBeUndefined();
  });
});
