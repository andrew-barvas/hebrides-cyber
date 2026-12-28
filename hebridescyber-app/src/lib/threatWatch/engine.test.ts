import { describe, expect, it } from "vitest";
import { BENCH_CASES, device, rule, service, webHost, windowsDevice } from "../../../bench/threatWatch/fixtures";
import expectations from "../../../bench/threatWatch/expectations.json";
import { evaluateRule, evaluateThreat, phraseMatch, stronger } from "./engine";
import { REASONS, reasonText } from "./reasons";
import { IIS_PRESENCE_RULES } from "./starters";
import type { ObservedAsset } from "./assets";

const cases = expectations.cases as Record<string, { verdict: string; confidence: string; reason: string }>;
const one = (rules: Parameters<typeof evaluateThreat>[0]["rules"], asset: ObservedAsset) => {
  const out = evaluateThreat({ version: 3, rules }, [asset]);
  expect(out).toHaveLength(1);
  return out[0];
};

describe("evaluateThreat: bench fixtures", () => {
  it.each(BENCH_CASES.map((c) => [c.id, c] as const))("%s", (_id, c) => {
    const a = one([c.rule], c.asset);
    expect({ verdict: a.verdict, confidence: a.confidence, reason: a.reason }).toEqual(cases[c.id]);
    expect(REASONS[a.reason]).toBe(a.verdict);
  });
});

describe("evaluateThreat: acceptance", () => {
  it("IIS seen with no version is Possibly exposed, Low, with the reason in words", () => {
    const a = one(IIS_PRESENCE_RULES, webHost([{ tech: "IIS" }]));
    expect(a.verdict).toBe("possibly_exposed");
    expect(["medium", "low"]).toContain(a.confidence);
    expect(a.confidence).toBe("low");
    expect(a.reason).toBe("version_unknown");
    const words = reasonText(a.reason, { product: String(a.evidence.observed.product) }, true);
    expect(words).toContain("We can see IIS");
    expect(words).toContain("Install the device agent");
  });

  it("IIS with a version in the banner is Possibly exposed, Medium: the patch level can't be seen from outside", () => {
    const a = one(IIS_PRESENCE_RULES, webHost([{ tech: "IIS", version: "10.0" }]));
    expect(a).toMatchObject({ verdict: "possibly_exposed", confidence: "medium", reason: "patch_level_unknown" });
  });

  it("a failed source is Couldn't check, never Not seen", () => {
    const a = one(IIS_PRESENCE_RULES, webHost([], { state: "error", note: "the scan failed" }));
    expect(a).toMatchObject({ verdict: "error", reason: "source_failed", fixEvidence: false });
    expect(a.evidence.ruleId).toBeNull();
    expect(a.evidence.observed).toEqual({ note: "the scan failed" });
  });
});

describe("evaluateThreat: assembly", () => {
  const apache = rule({ id: "web-apache", source: "web_tech", product: "Apache", vulnerable_if: { version_in: [{ endExcluding: "2.4.60" }] } });

  it("skips assets no rule reads", () => {
    const out = evaluateThreat({ version: 1, rules: [apache] }, [device(windowsDevice()), service("OpenSSH", "9.6", 22, "ssh"), webHost([{ tech: "Apache", version: "2.4.58" }])]);
    expect(out.map((a) => a.assetKind)).toEqual(["web_host"]);
  });

  it("returns nothing for a threat with no rules", () => {
    expect(evaluateThreat({ version: 1, rules: [] }, [webHost([{ tech: "IIS" }])])).toEqual([]);
  });

  it("the strongest rule wins: Exposed beats Possibly beats Not seen", () => {
    const presence = rule({ id: "web-apache-any", source: "web_tech", product: "Apache", vulnerable_if: { product_present: true }, verdict_when_vulnerable: "possibly", confidence: "low" });
    const a = one([presence, apache], webHost([{ tech: "Apache", version: "2.4.58" }]));
    expect(a.verdict).toBe("exposed");
    expect(a.evidence.ruleId).toBe("web-apache");
  });

  it("the strongest candidate wins when the source saw the product twice", () => {
    const a = one([apache], webHost([{ tech: "Apache", version: "2.4.62" }, { tech: "Apache", version: "2.4.50" }]));
    expect(a).toMatchObject({ verdict: "exposed", reason: "version_in_range" });
    expect(a.evidence.observed.version).toBe("2.4.50");
  });

  it("the evidence hash ignores times and the catalogue version, and changes with what was seen", () => {
    const asset = webHost([{ tech: "Apache", version: "2.4.58" }]);
    const a = evaluateThreat({ version: 1, rules: [apache] }, [asset])[0];
    const b = evaluateThreat({ version: 9, rules: [apache] }, [{ ...asset, observedAt: "2027-01-01T00:00:00.000Z" }])[0];
    const c = evaluateThreat({ version: 1, rules: [apache] }, [webHost([{ tech: "Apache", version: "2.4.59" }])])[0];
    expect(a.evidenceHash).toHaveLength(32);
    expect(b.evidenceHash).toBe(a.evidenceHash);
    expect(b.evidence.catalogueVersion).toBe(9);
    expect(c.evidenceHash).not.toBe(a.evidenceHash);
  });

  it("carries the source, rule and observation time in the evidence", () => {
    const a = one([apache], webHost([{ tech: "Apache", version: "2.4.58" }]));
    expect(a.evidence).toEqual({
      source: "web_scan",
      observed: { product: "Apache", version: "2.4.58", packagedBy: null },
      ruleId: "web-apache",
      catalogueVersion: 3,
      observedAt: "2026-12-01T00:00:00.000Z",
    });
  });
});

describe("evaluateRule: conditions and edge cases", () => {
  it("rule confidence caps the evidence", () => {
    const low = rule({ id: "r", source: "web_tech", product: "Apache", vulnerable_if: { version_in: [{ endExcluding: "2.4.60" }] }, confidence: "low" });
    expect(evaluateRule(low, webHost([{ tech: "Apache", version: "2.4.58" }])).confidence).toBe("low");
  });

  it("verdict_when_vulnerable possibly gives in_range_unconfirmed", () => {
    const r = rule({ id: "r", source: "service", product: "OpenSSH", vulnerable_if: { version_in: [{ endExcluding: "9.8" }] }, verdict_when_vulnerable: "possibly" });
    expect(evaluateRule(r, service("OpenSSH", "9.6", 22, "ssh"))).toMatchObject({ verdict: "possibly_exposed", reason: "in_range_unconfirmed" });
  });

  it("an OS condition off a device is unknown: Possibly exposed at most", () => {
    const r = rule({ id: "r", source: "web_tech", product: "IIS", applies_if: { os_family: "windows" }, vulnerable_if: { version_in: [{ endExcluding: "11.0" }] } });
    expect(evaluateRule(r, webHost([{ tech: "IIS", version: "10.0" }]))).toMatchObject({ verdict: "possibly_exposed", reason: "condition_unknown" });
  });

  it("iis_installed is read from the device", () => {
    const r = rule({ id: "r", source: "agent_http_sys", product: "HTTP.sys", applies_if: { iis_installed: true }, vulnerable_if: { version_in: [{ endExcluding: "10.0.20348.2340" }] } });
    const httpSys = { checked: true, version: "10.0.20348.2000" };
    expect(evaluateRule(r, device(windowsDevice({ httpSys, iis: { checked: true, installed: false } })))).toMatchObject({ verdict: "not_seen", reason: "not_applicable" });
    expect(evaluateRule(r, device(windowsDevice({ httpSys, iis: { checked: true, installed: true } })))).toMatchObject({ verdict: "exposed" });
    expect(evaluateRule(r, device(windowsDevice({ httpSys })))).toMatchObject({ verdict: "possibly_exposed", reason: "condition_unknown" });
  });

  it("a CPU requirement whose unknown means exposed doesn't hold the verdict back", () => {
    const r = rule({
      id: "r",
      source: "agent_java_runtime",
      product: "Java",
      vulnerable_if: { version_in: [{ endExcluding: "17.0.12" }] },
      requires: [{ cpu_feature: "avx512vbmi", unknown_means: "exposed" }],
    });
    expect(evaluateRule(r, device(windowsDevice({ java: { checked: true, runtimes: [{ version: "17.0.10", vendor: "" }] } })))).toMatchObject({ verdict: "exposed" });
  });

  it("a KB rule off a device can't see the patch level", () => {
    const r = rule({ id: "r", source: "service", product: "Microsoft IIS", vulnerable_if: { kb_missing_any: ["KB5042222"] } });
    expect(evaluateRule(r, service("Microsoft IIS httpd", "10.0"))).toMatchObject({ verdict: "possibly_exposed", reason: "patch_level_unknown" });
  });

  it("fixed_if alone wins on a device even when the version is in range", () => {
    const r = rule({
      id: "r",
      source: "agent_software",
      product: "Exchange",
      vulnerable_if: { version_in: [{ endExcluding: "15.2.1544" }] },
      fixed_if: { kb_present_any: ["KB5042222"] },
    });
    const facts = windowsDevice({ software: [{ name: "Microsoft Exchange Server", version: "15.2.1500" }], hotfixes: ["KB5042222"] });
    expect(evaluateRule(r, device(facts))).toMatchObject({ verdict: "not_seen", reason: "fixed_evidence", fixEvidence: true });
  });

  it("one of several updates installed is still missing the other", () => {
    const r = rule({ id: "r", source: "agent_software", product: "Exchange", vulnerable_if: { kb_missing_any: ["KB1111111", "KB2222222"] } });
    const facts = windowsDevice({ software: [{ name: "Microsoft Exchange Server", version: "15.2.1500" }], hotfixes: ["KB1111111"] });
    expect(evaluateRule(r, device(facts))).toMatchObject({ verdict: "exposed", observed: { kb: "KB2222222" } });
  });

  it("a version in a range that only sometimes applies is Possibly exposed", () => {
    const at = (conditional: boolean) => rule({ id: "r", source: "service", product: "OpenSSH", vulnerable_if: { version_in: [{ endExcluding: "9.8", conditional }] } });
    expect(evaluateRule(at(false), service("OpenSSH", "9.6", 22, "ssh")).verdict).toBe("exposed");
    expect(evaluateRule(at(true), service("OpenSSH", "9.6", 22, "ssh"))).toMatchObject({ verdict: "possibly_exposed", reason: "conditional_range" });
  });

  it("outside the ranges it could compare isn't proof of a fix while one couldn't be", () => {
    const after = (...extra: { endExcluding: string }[]) => evaluateRule(rule({ id: "r", source: "service", product: "OpenSSH", vulnerable_if: { version_in: [{ endExcluding: "9.8" }, ...extra] } }), service("OpenSSH", "9.9", 22, "ssh"));
    expect(after()).toMatchObject({ verdict: "not_seen", fixEvidence: true });
    expect(after({ endExcluding: "unknown" })).toMatchObject({ verdict: "not_seen", fixEvidence: false });
  });

  it("a .NET update reported by the agent counts as installed", () => {
    const r = rule({ id: "r", source: "agent_dotnet_update", product: ".NET Framework", vulnerable_if: { kb_missing_any: ["KB5042222"] } });
    const facts = windowsDevice({ hotfixes: [], dotnet: { checked: true, releases: ["4.8.1"], updates: ["KB5042222"] } });
    expect(evaluateRule(r, device(facts))).toMatchObject({ verdict: "not_seen", reason: "fixed_evidence" });
  });

  it("a device with no .NET, Java or HTTP.sys reported is Not seen for those rules", () => {
    const dotnet = rule({ id: "a", source: "agent_dotnet_update", product: ".NET Framework", vulnerable_if: { release_in: [{ lt: "4.9" }] } });
    const java = rule({ id: "b", source: "agent_java_runtime", product: "Java", vulnerable_if: { version_in: [{ endExcluding: "17.0.12" }] } });
    const httpSys = rule({ id: "c", source: "agent_http_sys", product: "HTTP.sys", vulnerable_if: { version_in: [{ endExcluding: "10.1" }] } });
    const facts = windowsDevice({ dotnet: { checked: true, releases: [], updates: [] }, java: { checked: true, runtimes: [] }, httpSys: { checked: true, version: null } });
    for (const r of [dotnet, java, httpSys]) expect(evaluateRule(r, device(facts)).verdict).toBe("not_seen");
  });

  it("agent rules on an asset with no device facts are Couldn't check", () => {
    const sw = rule({ id: "r", source: "agent_software", product: "Java", vulnerable_if: { product_present: true } });
    const empty: ObservedAsset = { ...device(windowsDevice()), facts: {} };
    expect(evaluateRule(sw, empty)).toMatchObject({ verdict: "error", reason: "inventory_incomplete" });
  });

  it("a version the parser can't order is Possibly exposed (version unknown)", () => {
    const r = rule({ id: "r", source: "service", product: "OpenSSH", vulnerable_if: { version_in: [{ endExcluding: "9.8" }] } });
    expect(evaluateRule(r, service("OpenSSH", "unknown-build", 22, "ssh"))).toMatchObject({ verdict: "possibly_exposed", reason: "version_unknown" });
    expect(evaluateRule(r, service("OpenSSH", null, 22, "ssh"))).toMatchObject({ verdict: "possibly_exposed", reason: "version_unknown", confidence: "low" });
  });

  it("matches a service on its service name too, and kit by product name", () => {
    const svc = rule({ id: "r", source: "service", product: "ssh", vulnerable_if: { product_present: true }, verdict_when_vulnerable: "possibly" });
    expect(evaluateRule(svc, service(null, null, 22, "ssh")).verdict).toBe("possibly_exposed");
    const kitRule = rule({ id: "k", source: "kit_item", product: "FortiOS", vulnerable_if: { product_present: true }, verdict_when_vulnerable: "possibly" });
    const kitAsset: ObservedAsset = { kind: "kit_item", key: "kit:1", label: "x", health: { state: "ok" }, observedAt: null, facts: { kit: { catalogueId: null, product: "Fortinet FortiOS", version: null } } };
    expect(evaluateRule(kitRule, kitAsset).verdict).toBe("possibly_exposed");
    expect(evaluateRule(kitRule, { ...kitAsset, facts: {} })).toMatchObject({ verdict: "not_seen" });
  });
});

describe("phraseMatch", () => {
  it("matches whole words, case-insensitively", () => {
    expect(phraseMatch("Java 17 Update 10", "java")).toBe(true);
    expect(phraseMatch("JavaScript runtime", "java")).toBe(false);
    expect(phraseMatch("Microsoft .NET Framework 4.8", ".net framework")).toBe(true);
    expect(phraseMatch(null, "java")).toBe(false);
    expect(phraseMatch("anything", "  ")).toBe(false);
  });
});

describe("stronger", () => {
  const o = (verdict: "exposed" | "possibly_exposed" | "error" | "not_seen", confidence: "high" | "medium" | "low", fixEvidence = false) =>
    ({ verdict, confidence, fixEvidence, reason: "not_seen", observed: {}, ruleId: null }) as const;
  it("ranks verdicts, then fix evidence for Not seen, then confidence", () => {
    expect(stronger(o("exposed", "low"), o("possibly_exposed", "high"))).toBe(true);
    expect(stronger(o("error", "low"), o("not_seen", "high"))).toBe(true);
    expect(stronger(o("not_seen", "low", true), o("not_seen", "high"))).toBe(true);
    expect(stronger(o("not_seen", "high"), o("not_seen", "low", true))).toBe(false);
    expect(stronger(o("possibly_exposed", "high"), o("possibly_exposed", "medium"))).toBe(true);
    expect(stronger(o("possibly_exposed", "medium"), o("possibly_exposed", "medium"))).toBe(false);
  });
});
