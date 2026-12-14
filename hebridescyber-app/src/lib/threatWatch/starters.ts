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
// Rules: NemesIIS carries presence-only rules (IIS_PRESENCE_RULES below);
// Java4Shell and IIS2Bleed have none yet, because what would settle them
// (Java runtimes and CPU features, the HTTP.sys version) is device-agent
// evidence that arrives in phase 4. Their pages say they can't be checked
// automatically yet.
//
// The catalogue job adds each one once, by slug, when it is missing. A
// curator's later edits, retirement or deletion are never overwritten.
import type { ThreatDraftInput } from "./catalogue";

export type StarterThreat = { draft: ThreatDraftInput; publish: boolean };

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

export const STARTER_THREATS: readonly StarterThreat[] = [
  {
    publish: true,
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
      rules: IIS_PRESENCE_RULES,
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
      rules: [],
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
      rules: [],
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
