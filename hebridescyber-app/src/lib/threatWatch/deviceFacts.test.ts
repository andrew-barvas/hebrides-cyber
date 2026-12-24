// Threat Watch phase 4 acceptance (docs/THREAT-WATCH.md §18 "Phase 4"):
// an agent payload goes through the real path, as the API route and the
// engine run take it: inventorySchema (what is stored) → observeDevice /
// readDeviceFacts → evaluateThreat with the shipped starter rules →
// planExposure (what is written).
import { describe, expect, it } from "vitest";
import { inventorySchema } from "../deviceAgent/inventorySchema";
import { ubuntuInventory, windowsInventory } from "../deviceAgent/testFixtures";
import { observeDevice } from "./assets";
import { threatDraftSchema, type MatchRule } from "./catalogue";
import { evaluateThreat, type Assessment } from "./engine";
import { planExposure, type ExposureRow } from "./reconcile";
import { IIS2BLEED_AGENT_RULES, JAVA4SHELL_AGENT_RULES, NEMESIIS_KBS, STARTER_THREATS } from "./starters";

const NOW = new Date("2026-12-15T09:00:00.000Z");
const T0 = "2026-12-14T09:00:00.000Z";
const T1 = NOW.toISOString();
const DEVICE = { id: "00000000-0000-4000-8000-0000000000d1", name: "WEB01", hostname: "web01", last_seen_at: T1, revoked_at: null };

const starterRules = (slug: string): MatchRule[] => threatDraftSchema.parse(STARTER_THREATS.find((s) => s.draft.slug === slug)!.draft).rules;

type Facts = Record<string, unknown>;
const facts = (over: Facts = {}): Facts => ({
  dotnet: { checked: true, releases: ["3.5", "4.8"], updates: [], runtimes: [] },
  java: { checked: true, runtimes: [] },
  http_sys: { checked: true, version: "10.0.20348.6016" },
  iis: { checked: true, installed: true, version: "10.0" },
  cpu: { checked: true, features: ["avx2", "avx512f", "avx512bw", "avx512vbmi", "bmi2"], virtual_machine: false },
  ...over,
});

/** A Windows Server 2022 web server's report, as a schema 2 agent sends it. */
function windowsReport(f: Facts | undefined, hotfixes: string[] = []) {
  const inv = windowsInventory();
  return { ...inv, schema_version: f ? 2 : 1, os: { ...inv.os, name: "Microsoft Windows Server 2022 Standard", version: "10.0.20348.6016", build: "20348" }, hotfixes: hotfixes.map((id) => ({ id })), ...(f ? { facts: f } : {}) };
}

/** What the engine says about the device for one threat's rules, after the stored round trip. */
function assess(rules: MatchRule[], body: unknown): Assessment {
  const stored = inventorySchema.parse(body);
  const asset = observeDevice(DEVICE, { inventory: JSON.parse(JSON.stringify(stored)), received_at: T1 }, NOW);
  expect(asset).not.toBeNull();
  const [a] = evaluateThreat({ version: 3, rules }, [asset!]);
  return a;
}

const openRecord = (a: Assessment): ExposureRow => {
  const plan = planExposure(null, a, T0);
  if (plan.action !== "insert") throw new Error("expected an insert");
  return { id: "e1", threat_id: "t-nemesiis", asset_id: "a1", ...plan.row };
};

describe("NemesIIS on a Windows server (agent .NET facts)", () => {
  const rules = starterRules("nemesiis");

  it("without the December .NET update: Exposed (High), kb_missing, and an open record", () => {
    const a = assess(rules, windowsReport(facts()));
    expect(a).toMatchObject({ verdict: "exposed", confidence: "high", reason: "kb_missing", fixEvidence: false });
    expect(a.evidence).toMatchObject({ source: "device_agent", ruleId: "agent-dotnet-kb" });
    expect(openRecord(a).status).toBe("open");
  });

  it("with the KB (from the .NET update history): Not seen with fix evidence, and it verifies the open record", () => {
    const before = openRecord(assess(rules, windowsReport(facts())));
    const a = assess(rules, windowsReport(facts({ dotnet: { checked: true, releases: ["3.5", "4.8"], updates: ["KB5137288"], runtimes: [] } })));
    expect(a).toMatchObject({ verdict: "not_seen", confidence: "high", reason: "fixed_evidence", fixEvidence: true });
    expect(a.evidence.observed.kb).toBe("KB5137288");
    const plan = planExposure(before, a, T1);
    expect(plan.action).toBe("update");
    if (plan.action !== "update") return;
    expect(plan.patch).toMatchObject({ verdict: "not_seen", status: "verified_fixed", verified_at: T1 });
    expect(plan.events.map((e) => e.kind)).toContain("verified");
  });

  it("counts the KB from Get-HotFix as well as from the .NET update list", () => {
    const a = assess(rules, windowsReport(facts(), ["KB5137288"]));
    expect(a).toMatchObject({ verdict: "not_seen", reason: "fixed_evidence", fixEvidence: true });
  });

  it("a Windows machine without IIS isn't applicable; a .NET 4.8.1-only machine in range is still checked", () => {
    expect(assess(rules, windowsReport(facts({ iis: { checked: true, installed: false } })))).toMatchObject({ verdict: "not_seen", reason: "not_applicable" });
    expect(assess(rules, windowsReport(facts({ dotnet: { checked: true, releases: ["4.8.1"], updates: [], runtimes: [] } })))).toMatchObject({ verdict: "exposed", reason: "kb_missing" });
  });

  it("a failed .NET collector is Couldn't check, and it never closes the open record", () => {
    const before = openRecord(assess(rules, windowsReport(facts())));
    const a = assess(rules, windowsReport(facts({ dotnet: { checked: false, releases: ["4.8"], updates: [], runtimes: [] } })));
    expect(a).toMatchObject({ verdict: "error", reason: "inventory_incomplete" });
    const plan = planExposure(before, a, T1);
    if (plan.action === "update") {
      expect(plan.patch.status ?? "open").toBe("open");
      expect(plan.patch.verdict ?? "exposed").toBe("exposed");
    }
  });

  it("lists the same KBs as vulnerable and as the fix", () => {
    const rule = rules.find((r) => r.id === "agent-dotnet-kb")!;
    expect(rule.vulnerable_if.kb_missing_any).toEqual(NEMESIIS_KBS);
    expect(rule.fixed_if?.kb_present_any).toEqual(NEMESIIS_KBS);
  });
});

describe("Java4Shell (agent Java runtimes and CPU features)", () => {
  const linux = (f: Facts) => ({ ...ubuntuInventory(), schema_version: 2, facts: f });
  const jdk = (version: string) => ({ checked: true, runtimes: [{ version, vendor: "Eclipse Adoptium", build: `${version}+9`, path: "/usr/lib/jvm/temurin-17" }] });

  it("a JDK in range on a CPU without AVX-512 VBMI: Possibly exposed (condition_not_met_now)", () => {
    const a = assess(JAVA4SHELL_AGENT_RULES as MatchRule[], linux(facts({ java: jdk("17.0.9"), cpu: { checked: true, features: ["avx2", "bmi2"], virtual_machine: true } })));
    expect(a).toMatchObject({ verdict: "possibly_exposed", reason: "condition_not_met_now", confidence: "high" });
    expect(a.evidence.observed.condition).toBe("avx512vbmi");
  });

  it("the same JDK where the CPU has the features: Exposed; an unknown CPU: Possibly exposed (condition_unknown)", () => {
    expect(assess(JAVA4SHELL_AGENT_RULES as MatchRule[], linux(facts({ java: jdk("17.0.9") })))).toMatchObject({ verdict: "exposed", reason: "version_in_range" });
    expect(assess(JAVA4SHELL_AGENT_RULES as MatchRule[], linux(facts({ java: jdk("21"), cpu: { checked: false, features: [] } })))).toMatchObject({ verdict: "possibly_exposed", reason: "condition_unknown" });
  });

  it("places versions on the fixes: 17.0.21 is in range, 17.0.21.1 and Java 11 and 8 are not", () => {
    expect(assess(JAVA4SHELL_AGENT_RULES as MatchRule[], linux(facts({ java: jdk("17.0.21") })))).toMatchObject({ verdict: "exposed" });
    for (const fixed of ["17.0.21.1", "21.0.13.1", "25.0.5.1", "11.0.25", "1.8.0_392", "17.0.5"]) {
      expect(assess(JAVA4SHELL_AGENT_RULES as MatchRule[], linux(facts({ java: jdk(fixed) }))), fixed).toMatchObject({ verdict: "not_seen", reason: "version_outside_range" });
    }
  });

  it("a failed Java collector is Couldn't check, and an old (schema 1) agent too", () => {
    expect(assess(JAVA4SHELL_AGENT_RULES as MatchRule[], linux(facts({ java: { checked: false, runtimes: [] } })))).toMatchObject({ verdict: "error", reason: "inventory_incomplete" });
    expect(assess(JAVA4SHELL_AGENT_RULES as MatchRule[], ubuntuInventory())).toMatchObject({ verdict: "error", reason: "inventory_incomplete" });
  });

  it("no Java on the machine: Not seen", () => {
    expect(assess(JAVA4SHELL_AGENT_RULES as MatchRule[], linux(facts()))).toMatchObject({ verdict: "not_seen", reason: "not_seen" });
  });
});

describe("IIS2Bleed (agent HTTP.sys version)", () => {
  const rules = IIS2BLEED_AGENT_RULES as MatchRule[];
  const http = (version: string) => ({ http_sys: { checked: true, version } });

  it("Server 2022 before December's build with IIS: Exposed; without IIS: Possibly exposed", () => {
    expect(assess(rules, windowsReport(facts(http("10.0.20348.5900"))))).toMatchObject({ verdict: "exposed", reason: "version_in_range", confidence: "high" });
    expect(assess(rules, windowsReport(facts({ ...http("10.0.20348.5900"), iis: { checked: true, installed: false } })))).toMatchObject({ verdict: "possibly_exposed", reason: "in_range_unconfirmed" });
  });

  it("the fixed build, or a hotpatch KB, is Not seen with fix evidence", () => {
    expect(assess(rules, windowsReport(facts(http("10.0.20348.6016"))))).toMatchObject({ verdict: "not_seen", reason: "version_outside_range", fixEvidence: true });
    expect(assess(rules, windowsReport(facts(http("10.0.26100.10185")), ["KB5135659"]))).toMatchObject({ verdict: "not_seen", reason: "fixed_evidence", fixEvidence: true });
  });

  // Read from a real Windows 11 26H2 PC on 2026-12-16: build 26300.10253 (the
  // 11 December out-of-band update), whose http.sys still says 26100 and whose
  // hotfix list has the later KB, not December's.
  it("a Windows 11 PC on a later update than December's is Not seen, without any of the listed KBs", () => {
    const report = windowsReport(facts({ ...http("10.0.26100.10248"), iis: { checked: true, installed: false } }), ["KB5143899", "KB5135565"]);
    expect(assess(rules, report)).toMatchObject({ verdict: "not_seen", reason: "version_outside_range", fixEvidence: true });
  });

  it("tells Windows 11 and Server 2025 apart on build 26100", () => {
    for (const vulnerable of ["10.0.26100.7462", "10.0.26100.10247", "10.0.26100.32230", "10.0.26100.34028"]) {
      expect(assess(rules, windowsReport(facts(http(vulnerable)))), vulnerable).toMatchObject({ verdict: "exposed", reason: "version_in_range" });
    }
    for (const fixed of ["10.0.26100.10248", "10.0.26100.10253", "10.0.26100.34029", "10.0.26100.34034"]) {
      expect(assess(rules, windowsReport(facts(http(fixed)))), fixed).toMatchObject({ verdict: "not_seen", reason: "version_outside_range", fixEvidence: true });
    }
  });

  it("a failed HTTP.sys read is Couldn't check; a Linux machine isn't applicable", () => {
    expect(assess(rules, windowsReport(facts({ http_sys: { checked: false, version: "" } })))).toMatchObject({ verdict: "error", reason: "inventory_incomplete" });
    expect(assess(rules, { ...ubuntuInventory(), schema_version: 2, facts: facts() })).toMatchObject({ verdict: "not_seen", reason: "not_applicable" });
  });
});

describe("old agents (schema 1)", () => {
  it("still report, and a threat that needs the new facts answers Couldn't check, never Not seen", () => {
    const a = assess(starterRules("nemesiis"), windowsReport(undefined));
    expect(a).toMatchObject({ verdict: "error", reason: "inventory_incomplete" });
  });
});
