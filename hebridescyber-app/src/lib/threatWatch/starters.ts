// The first three curated threats (docs/THREAT-WATCH.md §1, §18 phase 1).
//
// Every fact below was checked on 2026-12-14 against the CISA KEV feed
// (catalog 2026.12.11), NVD, and the vendor advisory: Microsoft's Security
// Update Guide for the two Microsoft CVEs, Oracle's alert and Red Hat's CVE
// page for the Java one. Nothing here describes how to exploit anything.
//
// - NemesIIS and Java4Shell are published: their names appear in the NVD
//   record's references, and every fact on the card is in KEV, NVD or the
//   vendor advisory.
// - IIS2Bleed stays a draft: the CVE, product, impact and fix are confirmed
//   by NVD and Microsoft, but the name itself appears only in press and
//   researcher write-ups, not in KEV, NVD or Microsoft's advisory. A curator
//   confirms it and publishes from the admin Threats tab.
//
// Rules. NemesIIS carries presence-only rules for what can be seen from
// outside (IIS_PRESENCE_RULES) and, from phase 4, a device-agent rule on the
// .NET Framework updates. Java4Shell and IIS2Bleed have device-agent rules
// only (Java runtimes and CPU features; the HTTP.sys version). The versions
// and KB numbers were read on 2026-12-14/15: Microsoft's Security Update
// Guide API (affected products, KBs and fixed builds), Red Hat's security
// data API and NVD (Java). Oracle's alert page refused automated reads, so
// the Java fixed versions are Red Hat's and NVD's.
//
// The catalogue job adds each one once, by slug, when it is missing. A
// curator's later edits, retirement or deletion are never overwritten. When
// a stored starter still has exactly the rules an earlier release of this
// file gave it (`previousRules`), the job brings its rules up to date and
// publishes that as a new version (job.ts, upgradeStarterRules).
import type { ThreatDraftInput } from "./catalogue";

export type StarterThreat = {
  draft: ThreatDraftInput;
  publish: boolean;
  /** The rule sets earlier releases shipped: a stored starter with one of these hasn't had its rules edited by a curator. */
  previousRules?: ThreatDraftInput["rules"][];
};

export const STARTER_NOTE = "Starter threat. Facts checked on 2026-12-14 against CISA KEV, NVD and the vendor advisory.";

const CHECKED = "2026-12-14";

/**
 * Phase 2: what can be seen of NemesIIS from outside. An IIS banner or an
 * ASP.NET header shows the platform, never the .NET Framework patch level,
 * so these rules give Possibly exposed at most (product_present), with the
 * reason in words. Confirming it needs the device agent's .NET facts (phase
 * 4). Product names are fingerprint.ts's ("IIS", "ASP.NET") and nmap's
 * ("Microsoft IIS httpd").
 */
export const IIS_PRESENCE_RULES: ThreatDraftInput["rules"] = [
  { id: "web-iis", source: "web_tech", product: "IIS", vulnerable_if: { product_present: true }, verdict_when_vulnerable: "possibly", confidence: "medium" },
  { id: "web-aspnet", source: "web_tech", product: "ASP.NET", vulnerable_if: { product_present: true }, verdict_when_vulnerable: "possibly", confidence: "medium" },
  { id: "service-iis", source: "service", product: "Microsoft IIS", vulnerable_if: { product_present: true }, verdict_when_vulnerable: "possibly", confidence: "medium" },
];

/**
 * NemesIIS's .NET Framework updates (Microsoft's Security Update Guide,
 * CVE-2026-142748): one per Windows version and .NET Framework release.
 * A device with any of them installed has the fix for its own combination.
 * Cumulative updates published later contain the fix too: a curator adds
 * their KBs to fixed_if as Microsoft supersedes these, or a machine that
 * skipped December's update reads as Exposed.
 */
export const NEMESIIS_KBS = [
  "KB5134786",
  "KB5137282",
  "KB5137284",
  "KB5137285",
  "KB5137287",
  "KB5137288",
  "KB5137289",
  "KB5137290",
  "KB5137295",
  "KB5137297",
  "KB5137299",
  "KB5138063",
];

/**
 * Phase 4: the device agent reads the .NET Framework releases and the .NET
 * updates installed, so NemesIIS can be confirmed on a server. It applies
 * where IIS is installed (the flaw is in ASP.NET's compilation pipeline, run
 * by IIS); a Windows machine without IIS is not applicable. Microsoft lists
 * .NET Framework 3.5 and 4.6.2 to 4.8.1.
 */
export const NEMESIIS_AGENT_RULES: ThreatDraftInput["rules"] = [
  {
    id: "agent-dotnet-kb",
    source: "agent_dotnet_update",
    product: "dotnet_framework",
    applies_if: { os_family: "windows", iis_installed: true },
    vulnerable_if: { release_in: [{ gte: "3.5", lt: "3.6" }, { gte: "4.6.2", lt: "4.9" }], kb_missing_any: NEMESIIS_KBS },
    fixed_if: { kb_present_any: NEMESIIS_KBS },
    verdict_when_vulnerable: "exposed",
    confidence: "high",
  },
];

/**
 * Java4Shell (CVE-2026-114938). Red Hat: OpenJDK 17.0.6 and later on x86-64
 * CPUs with avx512f, avx512bw, avx512vbmi and bmi2; Java 8 and 11 are not
 * affected. Fixed in 17.0.21.1, 21.0.13.1 and 25.0.5.1 (Red Hat's builds,
 * matching NVD's ranges); Corretto's 27.0.1.1.4 is NVD's only fix for 27, and
 * Oracle's last affected 27 is 27.0.1.0.3, so 27.0.1.1 is the bound. The
 * releases between the long-term ones (18 to 20, 22 to 24, 26) are past
 * their support and never got a fix. The agent's Java versions are padded
 * to four parts (assets.ts javaVersion), so "17.0.21" sits below 17.0.21.1.
 * A CPU without the features gives Possibly exposed (the machine, or the VM
 * host it moves to, could have them later); an unknown CPU gives Possibly
 * exposed too.
 */
export const JAVA4SHELL_AGENT_RULES: ThreatDraftInput["rules"] = [
  {
    id: "agent-java-runtime",
    source: "agent_java_runtime",
    product: "java",
    vulnerable_if: {
      version_in: [
        { startIncluding: "17.0.6", endExcluding: "17.0.21.1" },
        { startIncluding: "18", endExcluding: "21" },
        { startIncluding: "21", endExcluding: "21.0.13.1" },
        { startIncluding: "22", endExcluding: "25" },
        { startIncluding: "25", endExcluding: "25.0.5.1" },
        { startIncluding: "26", endExcluding: "27" },
        { startIncluding: "27", endExcluding: "27.0.1.1" },
      ],
    },
    requires: [
      { cpu_feature: "avx512vbmi", unknown_means: "possibly" },
      { cpu_feature: "avx512bw", unknown_means: "possibly" },
      { cpu_feature: "avx512f", unknown_means: "possibly" },
      { cpu_feature: "bmi2", unknown_means: "possibly" },
    ],
    verdict_when_vulnerable: "exposed",
    confidence: "high",
  },
];

/**
 * IIS2Bleed (CVE-2026-145705): the HTTP.sys driver's file version against
 * the build in December 2026's cumulative update (Microsoft's fixed build
 * numbers), per Windows release line. A changed system file carries the
 * update's build number. Microsoft lists two fixed builds for some lines
 * (a cumulative update and a hotpatch); the range ends at the cumulative
 * update's, and the hotpatch KBs count as the fix through fixed_if. Build
 * 26100 is shared by Windows 11 24H2 and Windows Server 2025, whose fixed
 * builds differ (10248 and 34029), so it has two ranges: Server's revisions
 * jumped from 7462 to 32230 in January 2026 and Windows 11's are still near
 * 10250 (Microsoft's release tables, 2026-12-16). Windows 11 25H2 and 26H2 are the same
 * files under another build number: their http.sys says 26100 too (read from
 * a 26300.10253 PC), so those machines are also placed by the 26100 ranges.
 * A machine running IIS is Exposed; one without IIS is Possibly exposed (the
 * driver is there, but nothing may be listening through it).
 */
export const IIS2BLEED_KBS = ["KB5133464", "KB5134633", "KB5134635", "KB5134640", "KB5134642", "KB5135564", "KB5135566", "KB5135659"];
const httpSysVulnerable = (build26100: { startIncluding: string; endExcluding: string }[]) => [
  { startIncluding: "10.0.17763.0", endExcluding: "10.0.17763.9623" },
  { startIncluding: "10.0.19041.0", endExcluding: "10.0.19041.7940" },
  { startIncluding: "10.0.19044.0", endExcluding: "10.0.19044.7940" },
  { startIncluding: "10.0.19045.0", endExcluding: "10.0.19045.7940" },
  { startIncluding: "10.0.20348.0", endExcluding: "10.0.20348.6016" },
  ...build26100,
  { startIncluding: "10.0.26200.0", endExcluding: "10.0.26200.10248" },
  { startIncluding: "10.0.26300.0", endExcluding: "10.0.26300.10248" },
  { startIncluding: "10.0.28000.0", endExcluding: "10.0.28000.3779" },
];
const iis2bleedRules = (versions: ReturnType<typeof httpSysVulnerable>): ThreatDraftInput["rules"] => [
  {
    id: "agent-http-sys-iis",
    source: "agent_http_sys",
    product: "HTTP.sys",
    applies_if: { os_family: "windows", iis_installed: true },
    vulnerable_if: { version_in: versions },
    fixed_if: { kb_present_any: IIS2BLEED_KBS },
    verdict_when_vulnerable: "exposed",
    confidence: "high",
  },
  {
    id: "agent-http-sys",
    source: "agent_http_sys",
    product: "HTTP.sys",
    applies_if: { os_family: "windows", iis_installed: false },
    vulnerable_if: { version_in: versions },
    fixed_if: { kb_present_any: IIS2BLEED_KBS },
    verdict_when_vulnerable: "possibly",
    confidence: "high",
  },
];
export const IIS2BLEED_AGENT_RULES = iis2bleedRules(
  httpSysVulnerable([
    { startIncluding: "10.0.26100.0", endExcluding: "10.0.26100.10248" },
    { startIncluding: "10.0.26100.30000", endExcluding: "10.0.26100.34029" },
  ]),
);
/** As first shipped (#338): one 26100 range, which read a patched Windows 11 PC as vulnerable once a later update replaced December's KB. */
export const IIS2BLEED_AGENT_RULES_V1 = iis2bleedRules(httpSysVulnerable([{ startIncluding: "10.0.26100.0", endExcluding: "10.0.26100.34029" }]));

export const STARTER_THREATS: readonly StarterThreat[] = [
  {
    publish: true,
    previousRules: [[], IIS_PRESENCE_RULES],
    draft: {
      slug: "nemesiis",
      name: "NemesIIS",
      severity: "critical",
      summary:
        "A flaw in Microsoft .NET Framework lets an attacker run their own code on a Windows web server without logging in, by sending it a specially made web request. It affects websites and web apps built with ASP.NET that run on IIS, Microsoft's web server. CISA lists it as actively exploited, including in ransomware campaigns. Microsoft released the fix on 8 December 2026.",
      affectedText:
        "Microsoft .NET Framework 3.5, 4.6.2, 4.7, 4.7.1, 4.7.2, 4.8 and 4.8.1 on supported versions of Windows and Windows Server, where ASP.NET web applications run. Microsoft says .NET 5 and later, and .NET Core, are not affected.",
      fixText:
        "Install Microsoft's December 2026 .NET Framework security update on every affected server, then restart it. Microsoft's advisory lists the update (KB number) for each version of Windows and .NET Framework.",
      mitigationText: null,
      blogSlug: null,
      disclosedAt: "2026-12-08",
      cves: ["CVE-2026-142748"],
      rules: [...IIS_PRESENCE_RULES, ...NEMESIIS_AGENT_RULES],
      safeChecks: [],
      guidance: [
        { kind: "fix", text: "Find the Windows servers that run websites or web apps on IIS. Your IT provider or hosting company can tell you which they are." },
        {
          kind: "fix",
          text: "On each one, install the December 2026 .NET Framework security update through Windows Update, or the KB listed for that Windows version in Microsoft's advisory.",
          linkUrl: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748",
        },
        { kind: "fix", text: "Restart the server, then check that Windows Update shows the update as installed." },
        {
          kind: "after_patch",
          text: "This flaw was exploited before the fix was out, so ask your IT provider to check each server for signs of an intruder: unfamiliar files in the website folders, new user accounts or unexpected scheduled tasks.",
        },
        { kind: "after_patch", text: "If a server was reachable from the internet before you patched, change the passwords and keys stored in its website configuration." },
      ],
      sources: [
        { kind: "vendor", url: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748", title: "Microsoft: .NET Framework Remote Code Execution Vulnerability", retrievedAt: CHECKED },
        { kind: "cisa", url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-142748", title: "CISA Known Exploited Vulnerabilities: CVE-2026-142748", retrievedAt: CHECKED },
        { kind: "nvd", url: "https://nvd.nist.gov/vuln/detail/CVE-2026-142748", title: "NVD: CVE-2026-142748", retrievedAt: CHECKED },
      ],
    },
  },
  {
    publish: true,
    previousRules: [[]],
    draft: {
      slug: "java4shell",
      name: "Java4Shell",
      severity: "critical",
      summary:
        "A flaw in Java can let an attacker take over a Java application without logging in, by sending it data it processes, for example through a web service. It only affects Java running on Intel or AMD (x86-64) processors that support the AVX-512 VBMI instruction set. ARM processors, and processors without that feature, are not known to be affected. Fixes were released on 17 November 2026. Many business applications bundle their own copy of Java, so each one needs checking.",
      affectedText:
        "Java 17.0.6 and later, including Java 21, 25 and 27, from Oracle and in OpenJDK builds such as Red Hat's, Amazon Corretto and Ubuntu's. Oracle also lists GraalVM for JDK 17 and 21, GraalVM Enterprise Edition 21 and its Java SE 8 Enterprise Performance Pack. Red Hat says Java 8 and 11 are not affected. Only x86-64 processors with AVX-512 VBMI are affected.",
      fixText:
        "Update Java to your vendor's November 2026 security release on every machine, and in every application that bundles its own Java, then restart those applications. Oracle's advisory and your Java vendor's advisory list the fixed versions.",
      mitigationText: null,
      blogSlug: null,
      disclosedAt: "2026-11-17",
      cves: ["CVE-2026-114938"],
      rules: JAVA4SHELL_AGENT_RULES,
      safeChecks: [],
      guidance: [
        { kind: "fix", text: "List the machines and applications that run Java 17 or later, including applications that bundle their own copy of Java." },
        {
          kind: "fix",
          text: "Install your Java vendor's November 2026 update, or the application vendor's update that includes it.",
          linkUrl: "https://www.oracle.com/security-alerts/cspunov2026.html",
        },
        { kind: "fix", text: "Restart each Java application, so the updated version is the one running." },
        {
          kind: "after_patch",
          text: "If an affected application was reachable from the internet before you patched and holds passwords, keys or session tokens, change them.",
        },
      ],
      sources: [
        { kind: "vendor", url: "https://www.oracle.com/security-alerts/cspunov2026.html", title: "Oracle Security Alert, November 2026", retrievedAt: CHECKED },
        { kind: "vendor", url: "https://access.redhat.com/security/cve/cve-2026-114938", title: "Red Hat: CVE-2026-114938", retrievedAt: CHECKED },
        {
          kind: "cisa",
          url: "https://www.cisa.gov/news-events/alerts/2026/11/17/critical-java-vulnerability-requires-immediate-patching",
          title: "CISA alert: critical Java vulnerability requires immediate patching",
          retrievedAt: CHECKED,
        },
        { kind: "nvd", url: "https://nvd.nist.gov/vuln/detail/CVE-2026-114938", title: "NVD: CVE-2026-114938", retrievedAt: CHECKED },
      ],
    },
  },
  {
    publish: false,
    previousRules: [[], IIS2BLEED_AGENT_RULES_V1],
    draft: {
      slug: "iis2bleed",
      name: "IIS2Bleed",
      severity: "high",
      summary:
        "A flaw in HTTP.sys, the part of Windows that receives web requests for IIS, can let an attacker read parts of the server's memory without logging in. That memory can hold sensitive data. Microsoft released the fix on 8 December 2026 and said it had not seen the flaw exploited at that time.",
      affectedText: "Windows Server 2019, 2022 and 2025, and Windows 10 and 11, as listed in Microsoft's advisory. Servers that run IIS websites are the ones reachable from the internet.",
      fixText: "Install Microsoft's December 2026 cumulative security update for your version of Windows, then restart. Microsoft's advisory lists the KB number for each version.",
      mitigationText: null,
      blogSlug: null,
      disclosedAt: "2026-12-08",
      cves: ["CVE-2026-145705"],
      rules: IIS2BLEED_AGENT_RULES,
      safeChecks: [],
      guidance: [
        {
          kind: "fix",
          text: "Install the December 2026 cumulative update through Windows Update on each Windows server that runs IIS, then restart it.",
          linkUrl: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705",
        },
      ],
      sources: [
        { kind: "vendor", url: "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705", title: "Microsoft: HTTP.sys Information Disclosure Vulnerability", retrievedAt: CHECKED },
        { kind: "nvd", url: "https://nvd.nist.gov/vuln/detail/CVE-2026-145705", title: "NVD: CVE-2026-145705", retrievedAt: CHECKED },
      ],
    },
  },
];
