// Threat Watch engine bench (docs/THREAT-WATCH.md §16): one or more fixture
// assets per rule source, each run through the real engine against a rule,
// with the verdict, confidence and reason it must give in
// bench/threatWatch/expectations.json. Defensive only: these are inventory
// facts (product names, versions, update numbers, CPU flags), never anything
// that touches a machine.
//
// Run by bench/threatWatch/threatWatch.test.ts (npm run bench:test) and by
// src/lib/threatWatch/engine.test.ts (the unit gate), so a change to the
// engine that moves any verdict fails both.
import type { DeviceFacts, ObservedAsset } from "../../src/lib/threatWatch/assets";
import type { MatchRule } from "../../src/lib/threatWatch/catalogue";

export type BenchCase = {
  /** Matches an entry in expectations.json. */
  id: string;
  rule: MatchRule;
  asset: ObservedAsset;
};

const AT = "2026-12-01T00:00:00.000Z";

export function rule(partial: Partial<MatchRule> & Pick<MatchRule, "id" | "source" | "product" | "vulnerable_if">): MatchRule {
  return { verdict_when_vulnerable: "exposed", confidence: "high", ...partial } as MatchRule;
}

export const webHost = (web: Array<{ tech: string; version?: string | null; packagedBy?: string | null }>, health: ObservedAsset["health"] = { state: "ok" }): ObservedAsset => ({
  kind: "web_host",
  key: "www.example.test",
  label: "www.example.test",
  health,
  observedAt: AT,
  facts: { web: web.map((w) => ({ tech: w.tech, version: w.version ?? null, packagedBy: w.packagedBy ?? null })) },
});

export const service = (product: string | null, version: string | null, port = 443, svc = "https"): ObservedAsset => ({
  kind: "service",
  key: `www.example.test:${port}/tcp`,
  label: `www.example.test port ${port}`,
  health: { state: "ok" },
  observedAt: AT,
  facts: { service: { port, protocol: "tcp", service: svc, product, version } },
});

export const kit = (catalogueId: string | null, product: string, version: string | null): ObservedAsset => ({
  kind: "kit_item",
  key: "kit:00000000-0000-4000-8000-000000000001",
  label: product,
  health: { state: "ok" },
  observedAt: AT,
  facts: { kit: { catalogueId, product, version } },
});

export const windowsDevice = (extra: Partial<DeviceFacts> = {}): DeviceFacts => ({
  osFamily: "windows",
  osName: "Windows Server 2022",
  osVersion: "10.0",
  osBuild: "20348",
  softwareChecked: true,
  software: [],
  hotfixes: ["KB5000001"],
  ...extra,
});

export const device = (facts: DeviceFacts, health: ObservedAsset["health"] = { state: "ok" }): ObservedAsset => ({
  kind: "device",
  key: "device:00000000-0000-4000-8000-000000000002",
  label: "FILESERVER",
  health,
  observedAt: AT,
  facts: { device: facts },
});

// ---- Rules, one per source ---------------------------------------------------------------

const IIS_WEB = rule({ id: "web-iis", source: "web_tech", product: "IIS", vulnerable_if: { product_present: true }, verdict_when_vulnerable: "possibly", confidence: "medium" });
const APACHE_WEB = rule({ id: "web-apache", source: "web_tech", product: "Apache", vulnerable_if: { version_in: [{ startIncluding: "2.4.0", endExcluding: "2.4.60" }] } });
const IIS_SERVICE = rule({ id: "service-iis", source: "service", product: "Microsoft IIS", vulnerable_if: { product_present: true }, verdict_when_vulnerable: "possibly", confidence: "medium" });
const OPENSSH_SERVICE = rule({ id: "service-openssh", source: "service", product: "OpenSSH", vulnerable_if: { version_in: [{ startIncluding: "8.5", endExcluding: "9.8" }] } });
const FORTIOS_KIT = rule({ id: "kit-fortios", source: "kit_item", product: "fortinet-fortios", vulnerable_if: { version_in: [{ startIncluding: "7.2.0", endExcluding: "7.2.8" }] } });
const DOTNET_SOFTWARE = rule({
  id: "agent-dotnet-software",
  source: "agent_software",
  product: ".NET Framework",
  vulnerable_if: { kb_missing_any: ["KB5042222"] },
  fixed_if: { kb_present_any: ["KB5042222"] },
});
const DOTNET_UPDATE = rule({
  id: "agent-dotnet-update",
  source: "agent_dotnet_update",
  product: ".NET Framework",
  applies_if: { os_family: "windows" },
  vulnerable_if: { release_in: [{ gte: "4.8", lt: "4.9" }], kb_missing_any: ["KB5042222"] },
  fixed_if: { kb_present_any: ["KB5042222"] },
});
const JAVA_RUNTIME = rule({
  id: "agent-java",
  source: "agent_java_runtime",
  product: "Java",
  vulnerable_if: { version_in: [{ startIncluding: "17.0.0", endExcluding: "17.0.12" }] },
  requires: [{ cpu_feature: "avx512vbmi", unknown_means: "possibly" }],
});
const HTTP_SYS = rule({
  id: "agent-http-sys",
  source: "agent_http_sys",
  product: "HTTP.sys",
  applies_if: { os_family: "windows" },
  vulnerable_if: { version_in: [{ startIncluding: "10.0.20348.0", endExcluding: "10.0.20348.2340" }] },
});
const CPU_FEATURE = rule({ id: "agent-cpu", source: "agent_cpu_feature", product: "avx512vbmi", vulnerable_if: { product_present: true } });

const java = (version: string) => ({ checked: true, runtimes: [{ version, vendor: "Eclipse Adoptium" }] });

export const BENCH_CASES: BenchCase[] = [
  // web_tech
  { id: "web-iis-no-version", rule: IIS_WEB, asset: webHost([{ tech: "IIS" }, { tech: "ASP.NET" }]) },
  { id: "web-iis-with-version", rule: IIS_WEB, asset: webHost([{ tech: "IIS", version: "10.0" }]) },
  { id: "web-iis-absent", rule: IIS_WEB, asset: webHost([{ tech: "nginx", version: "1.24.0" }]) },
  { id: "web-scan-failed", rule: IIS_WEB, asset: webHost([], { state: "error", note: "the last scan of www.example.test couldn't read what the site runs" }) },
  { id: "web-apache-in-range", rule: APACHE_WEB, asset: webHost([{ tech: "Apache", version: "2.4.58" }]) },
  { id: "web-apache-distro", rule: APACHE_WEB, asset: webHost([{ tech: "Apache", version: "2.4.58", packagedBy: "Ubuntu" }]) },
  { id: "web-apache-fixed", rule: APACHE_WEB, asset: webHost([{ tech: "Apache", version: "2.4.62" }]) },
  { id: "web-apache-partial", rule: APACHE_WEB, asset: webHost([{ tech: "Apache", version: "2.4" }]) },
  // service
  { id: "service-iis-banner", rule: IIS_SERVICE, asset: service("Microsoft IIS httpd", "10.0") },
  { id: "service-openssh-in-range", rule: OPENSSH_SERVICE, asset: service("OpenSSH", "9.6", 22, "ssh") },
  { id: "service-openssh-fixed", rule: OPENSSH_SERVICE, asset: service("OpenSSH", "9.8", 22, "ssh") },
  { id: "service-other", rule: OPENSSH_SERVICE, asset: service("nginx", "1.24.0") },
  // kit_item
  { id: "kit-in-range", rule: FORTIOS_KIT, asset: kit("fortinet-fortios", "FortiOS", "7.2.5") },
  { id: "kit-no-version", rule: FORTIOS_KIT, asset: kit("fortinet-fortios", "FortiOS", null) },
  { id: "kit-other", rule: FORTIOS_KIT, asset: kit("sonicwall-sonicos", "SonicOS", "7.0.1") },
  // agent_software
  { id: "agent-kb-missing", rule: DOTNET_SOFTWARE, asset: device(windowsDevice({ software: [{ name: "Microsoft .NET Framework 4.8", version: "4.8.04084" }] })) },
  {
    id: "agent-kb-present",
    rule: DOTNET_SOFTWARE,
    asset: device(windowsDevice({ software: [{ name: "Microsoft .NET Framework 4.8", version: "4.8.04084" }], hotfixes: ["KB5000001", "KB5042222"] })),
  },
  { id: "agent-no-update-list", rule: DOTNET_SOFTWARE, asset: device(windowsDevice({ software: [{ name: "Microsoft .NET Framework 4.8", version: "4.8.04084" }], hotfixes: [] })) },
  { id: "agent-software-unreadable", rule: DOTNET_SOFTWARE, asset: device(windowsDevice({ softwareChecked: false })) },
  { id: "agent-stale", rule: DOTNET_SOFTWARE, asset: device(windowsDevice(), { state: "stale", note: "the agent on FILESERVER hasn't reported for 12 days" }) },
  // agent_dotnet_update
  { id: "dotnet-kb-missing", rule: DOTNET_UPDATE, asset: device(windowsDevice({ dotnet: { checked: true, releases: ["4.8.1"], updates: [] } })) },
  { id: "dotnet-not-reported", rule: DOTNET_UPDATE, asset: device(windowsDevice()) },
  { id: "dotnet-linux", rule: DOTNET_UPDATE, asset: device(windowsDevice({ osFamily: "linux" })) },
  // agent_java_runtime
  { id: "java-in-range-feature-present", rule: JAVA_RUNTIME, asset: device(windowsDevice({ java: java("17.0.10"), cpu: { checked: true, features: ["avx2", "avx512vbmi"] } })) },
  { id: "java-in-range-feature-absent", rule: JAVA_RUNTIME, asset: device(windowsDevice({ java: java("17.0.10"), cpu: { checked: true, features: ["avx2"] } })) },
  { id: "java-in-range-feature-unknown", rule: JAVA_RUNTIME, asset: device(windowsDevice({ java: java("17.0.10") })) },
  { id: "java-fixed", rule: JAVA_RUNTIME, asset: device(windowsDevice({ java: java("17.0.12"), cpu: { checked: true, features: ["avx512vbmi"] } })) },
  { id: "java-not-reported", rule: JAVA_RUNTIME, asset: device(windowsDevice()) },
  // agent_http_sys
  { id: "http-sys-in-range", rule: HTTP_SYS, asset: device(windowsDevice({ httpSys: { checked: true, version: "10.0.20348.2000" } })) },
  { id: "http-sys-not-reported", rule: HTTP_SYS, asset: device(windowsDevice()) },
  // agent_cpu_feature
  { id: "cpu-feature-present", rule: CPU_FEATURE, asset: device(windowsDevice({ cpu: { checked: true, features: ["avx512vbmi"] } })) },
  { id: "cpu-feature-absent", rule: CPU_FEATURE, asset: device(windowsDevice({ cpu: { checked: true, features: ["avx2"] } })) },
];
