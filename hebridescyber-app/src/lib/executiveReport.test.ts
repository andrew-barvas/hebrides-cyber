import { describe, it, expect } from "vitest";
import { collectWhatToLog, escapeHtml, plainText, prioritise, ratingFor, renderExecutiveReportHtml, safeLogoUrl, REPORT_MUTED, REPORT_TEXT, type ExecutiveReportInput } from "./executiveReport";
import { buildTriageIndex, EMPTY_TRIAGE_INDEX, type TriageDbRow } from "./findingTriage";
import type { Finding } from "./scanners";

const f = (over: Partial<Finding> & { title: string }): Finding => ({ severity: "medium", detail: "Detail text.", checkId: `x.${over.title}`, ...over });
const NOW = new Date("2026-10-05T12:00:00Z");

function input(over: Partial<ExecutiveReportInput> = {}): ExecutiveReportInput {
  return {
    targetUrl: "https://www.example.com/",
    scannedAt: "2026-10-04T09:00:00Z",
    score: 72,
    summary: "Overall fair.",
    findings: [f({ title: "Low thing", severity: "low" }), f({ title: "Crit thing", severity: "critical", remediation: "**Patch** it: see [docs](https://x). ```code```" })],
    results: { tls: { status: "checked" } },
    triage: EMPTY_TRIAGE_INDEX,
    now: NOW,
    ...over,
  };
}

const triageRow = (checkId: string, state: TriageDbRow["state"]): TriageDbRow => ({
  id: "1", owner: "o", target_host: "www.example.com", check_id: checkId, state, reason: "internal note", expires_at: null, created_by: null, created_at: "", updated_at: "",
});

describe("the summary", () => {
  it("is labelled only when the AI wrote it", () => {
    expect(renderExecutiveReportHtml(input({ results: { summary_by_ai: true } }))).toContain("Written by AI");
    expect(renderExecutiveReportHtml(input())).not.toContain("Written by AI");
    expect(renderExecutiveReportHtml(input({ summary: null, results: { summary_by_ai: true } }))).not.toContain("Written by AI");
  });
});

describe("helpers", () => {
  it("escapes quotes as well as angle brackets and ampersands", () => {
    expect(escapeHtml(`<a href="x" onclick='y'>&`)).toBe("&lt;a href=&quot;x&quot; onclick=&#39;y&#39;&gt;&amp;");
  });
  it("only accepts https logos", () => {
    expect(safeLogoUrl("https://cdn.test/a.png")).toBe("https://cdn.test/a.png");
    for (const bad of ["http://cdn.test/a.png", "javascript:alert(1)", "file:///etc/passwd", "not a url", "", undefined]) expect(safeLogoUrl(bad)).toBeNull();
  });
  it("flattens markdown and truncates", () => {
    expect(plainText("**Patch** it: see [docs](https://x). ```code``` now", 100)).toBe("Patch it: see docs. now");
    expect(plainText("a".repeat(50), 10)).toBe(`${"a".repeat(9)}…`);
  });
  it("rates scores", () => {
    expect([null, 95, 80, 60, 10].map((s) => ratingFor(s).label)).toEqual(["Not scored", "Strong", "Good", "Needs attention", "At risk"]);
  });
  it("orders by severity, then known-exploited, then EPSS, then easiest fix", () => {
    const list = [
      f({ title: "hard", severity: "high", fixDifficulty: "hard" }),
      f({ title: "easy", severity: "high", fixDifficulty: "easy" }),
      f({ title: "unrated", severity: "high" }),
      f({ title: "unrated2", severity: "high" }),
      f({ title: "epss", severity: "high", threatIntel: { knownExploited: false, epss: 0.9 } }),
      f({ title: "kev", severity: "high", threatIntel: { knownExploited: true } }),
      f({ title: "crit", severity: "critical" }),
    ];
    expect(prioritise(list).map((x) => x.title)).toEqual(["crit", "kev", "epss", "easy", "hard", "unrated", "unrated2"]);
  });
});

describe("renderExecutiveReportHtml", () => {
  it("names a deep check that failed, and never says every check completed", () => {
    const html = renderExecutiveReportHtml(input({ results: { tls: { status: "checked" }, extended: { deepTls: { status: "error" } } } }));
    expect(html).toContain("Detailed encryption check");
    expect(html).not.toContain("Every automated check in this scan completed");
    expect(renderExecutiveReportHtml(input())).toContain("Every automated check in this scan completed");
  });

  it("prints text in the shared dark report colours, not the old hard-to-read grey", () => {
    const html = renderExecutiveReportHtml(input());
    expect(html).toContain(`color: ${REPORT_TEXT}`);
    expect(html).toContain(`color: ${REPORT_MUTED}`);
    expect(html).not.toMatch(/#64727f|#1f2933/i);
  });

  it("shows the score, severity counts, ordered priorities and the default identity", () => {
    const html = renderExecutiveReportHtml(input());
    expect(html).toContain("Hebrides Cyber");
    expect(html).toContain(">72<");
    expect(html).toContain("Needs attention");
    expect(html.indexOf("Crit thing")).toBeLessThan(html.indexOf("Low thing"));
    expect(html).toContain("How to fix:</b> Patch it: see docs.");
    expect(html).not.toMatch(/"results"|\{\s*"tls"/); // no raw JSON appendix
    expect(html).toContain("Every automated check in this scan completed.");
    expect(html).toContain("Scanned:</b> 2026-10-04");
  });

  it("prints a finding's evidence in one escaped line, and nothing for findings without it", () => {
    const evidence = {
      request: { method: "GET" as const, url: "https://www.example.com/.env" },
      response: { status: 200, headers: { "content-type": "text/plain" } },
      matched: "<DB_>",
      capturedAt: "2026-10-30T12:00:00.000Z",
    };
    const html = renderExecutiveReportHtml(input({ findings: [f({ title: "Env", severity: "critical", evidence }), f({ title: "Plain", severity: "low" })] }));
    expect(html).toContain("GET https://www.example.com/.env → 200 (text/plain); matched: &lt;DB_&gt;");
    expect(html.match(/class="ev"/g)?.length).toBe(2); // the priority card and the table row, only for "Env"
  });

  it("is white-labelled: no Hebrides Cyber anywhere, agency name in header and footer, https logo only", () => {
    const html = renderExecutiveReportHtml(input({ branding: { name: "Acme Secure", logoUrl: "https://cdn.test/logo.png" } }));
    expect(html).not.toMatch(/Hebrides/i);
    expect(html).toContain("<h1>Acme Secure</h1>");
    expect(html).toContain('src="https://cdn.test/logo.png"');
    expect(html).toContain("Prepared by Acme Secure.");
    const insecure = renderExecutiveReportHtml(input({ branding: { name: "Acme", logoUrl: "javascript:alert(1)" } }));
    expect(insecure).not.toContain("<img");
    expect(renderExecutiveReportHtml(input({ branding: { logoUrl: "https://cdn.test/l.png" } }))).toContain("<h1>Security Report</h1>");
  });

  it("names the client it was made for, escaped, and only when there is one", () => {
    expect(renderExecutiveReportHtml(input({ clientName: "Smith <& Sons>" }))).toContain("Prepared for Smith &lt;&amp; Sons&gt;");
    expect(renderExecutiveReportHtml(input({}))).not.toContain("Prepared for");
    expect(renderExecutiveReportHtml(input({ clientName: "Smith", clientLogoUrl: "https://cdn.test/smith.png" }))).toContain('src="https://cdn.test/smith.png"');
    expect(renderExecutiveReportHtml(input({ clientName: "Smith", clientLogoUrl: "http://cdn.test/smith.png" }))).not.toContain("smith.png");
  });

  it("escapes finding text and branding so a hostile value cannot inject markup", () => {
    const html = renderExecutiveReportHtml(input({ findings: [f({ title: `<img src=x onerror="alert(1)">`, severity: "high", detail: "<script>x</script>" })], branding: { name: `"><script>y</script>` } }));
    expect(html).not.toContain("<script>");
    expect(html).not.toContain('onerror="alert');
    expect(html).toContain("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;");
  });

  it("leaves out false positives, lists accepted risks separately and does not count them", () => {
    const triage = buildTriageIndex([triageRow("x.FP", "false_positive"), triageRow("x.Accepted", "accepted_risk")], NOW);
    const html = renderExecutiveReportHtml(input({ findings: [f({ title: "FP", severity: "high" }), f({ title: "Accepted", severity: "high" }), f({ title: "Real", severity: "high" })], triage }));
    expect(html).not.toContain(">FP<");
    expect(html).toContain("Accepted or snoozed risks");
    expect(html).toMatch(/<li>Accepted <span class="muted">— Accepted \/ authorised<\/span><\/li>/);
    expect(html).not.toContain("internal note");
    expect(html).toContain("All open findings (1)");
  });

  it("says which checks did not finish, singular and plural", () => {
    const one = renderExecutiveReportHtml(input({ results: { dns: { status: "error" } } }));
    expect(one).toContain("Checks that did not finish");
    expect(one).toContain("DNS and email protection — could not complete");
    expect(one).toContain("it was not able");
    const two = renderExecutiveReportHtml(input({ results: { dns: { status: "error" }, ports: { status: "partial" }, waf: { status: "not_configured" } } }));
    expect(two).toContain("they were not able");
    expect(two).toContain("Open ports — completed only in part");
  });

  it("handles an unscored scan with no findings, no summary and no scan date", () => {
    const html = renderExecutiveReportHtml(input({ score: null, summary: null, findings: [], scannedAt: null, results: null }));
    expect(html).toContain("Not scored");
    expect(html).toContain("No summary was recorded");
    expect(html).toContain("No open findings above informational level");
    expect(html).toContain("No open findings.");
    expect(html).toContain("Scanned:</b> 2026-10-05");
  });

  it("ranks and flags findings a follow-up check confirmed as exploitable", () => {
    const proven = f({ title: "proven", severity: "high", metadata: { proofOfExploit: { confirmed: true, evidence: "e" } } });
    const other = f({ title: "other", severity: "high" });
    expect(prioritise([other, proven]).map((x) => x.title)).toEqual(["proven", "other"]);
    expect(renderExecutiveReportHtml(input({ findings: [proven] }))).toContain("confirmed exploitable");
  });

  it("marks actively exploited findings and shows fix effort", () => {
    const html = renderExecutiveReportHtml(input({ findings: [f({ title: "Old lib", severity: "high", threatIntel: { knownExploited: true }, fixDifficulty: "easy", remediation: "Upgrade." })] }));
    expect(html).toContain("actively exploited");
    expect(html).toContain("under an hour");
  });

  it("names the CWE and ATT&CK technique for a mapped finding, with MITRE's attribution", () => {
    const html = renderExecutiveReportHtml(input({ findings: [f({ title: "Open RDP", severity: "high", checkId: "network-exposure.open-port:3389" })] }));
    expect(html).toContain('<a href="https://attack.mitre.org/techniques/T1133/">T1133</a> External Remote Services');
    expect(html).toContain("<td>T1133, T1190</td>");
    expect(html).toContain("registered trademark of The MITRE Corporation");
  });

  it("uses refs stored on the finding over the checkId lookup, and leaves unmapped findings and the attribution out", () => {
    const stored = f({ title: "SQLi", severity: "high", checkId: "unmapped.thing", cwe: ["CWE-89"], attackRefs: [{ id: "T1190", name: "Exploit Public-Facing Application", url: "https://attack.mitre.org/techniques/T1190/" }] });
    expect(renderExecutiveReportHtml(input({ findings: [stored] }))).toContain("<td>CWE-89, T1190</td>");
    const plain = renderExecutiveReportHtml(input());
    expect(plain).not.toContain("Why it matters");
    expect(plain).not.toContain("MITRE Corporation");
  });

  it("lists what to log per technique, most urgent first, and puts reconnaissance apart", () => {
    const rdp = f({ title: "Open RDP", severity: "high", checkId: "network-exposure.open-port:3389" });
    const spoof = f({ title: "No DMARC", severity: "medium", checkId: "dns.dmarc-missing" });
    const leak = f({ title: "Version shown", severity: "low", checkId: "headers.info-disclosure" });
    const { logged, recon } = collectWhatToLog([leak, spoof, rdp]);
    expect(logged.map((t) => t.id)).toEqual(["T1133", "T1190", "T1566"]);
    expect(recon.map((t) => t.id)).toEqual(["T1592.002"]);
    const html = renderExecutiveReportHtml(input({ findings: [leak, spoof, rdp] }));
    expect(html).toContain("<h2>What to log</h2>");
    expect(html).toContain("DMARC aggregate reports for your domain");
    expect(html).toMatch(/T1592\.002 Gather Victim Host Information: Software: information gathering that happens outside your systems/);
  });

  it("leaves the what-to-log section out when no finding maps to a technique", () => {
    expect(renderExecutiveReportHtml(input())).not.toContain("What to log");
  });

  it("falls back to the raw target when it is not a URL", () => {
    expect(renderExecutiveReportHtml(input({ targetUrl: "unknown" }))).toContain("<b>Site:</b> unknown");
  });

  it("uses the default clock when none is given", () => {
    const html = renderExecutiveReportHtml({ ...input(), now: undefined });
    expect(html).toContain(`Report date:</b> ${new Date().toISOString().slice(0, 10)}`);
  });
});

describe("exploitability section", () => {
  const rating = (over: Partial<NonNullable<Finding["exploitabilityAssessment"]>> = {}) => ({ score: 87, band: "likely" as const, confidence: "medium" as const, nonIntrusive: false, modelVersion: "exp-v1", ...over });
  const rated = (title: string, over = {}) => f({ title, checkId: `c.${title}`, exploitabilityAssessment: rating(over) });
  const HEADING = "What to fix first, and why";

  it("is left out by default, and when nothing is rated", () => {
    expect(renderExecutiveReportHtml(input({ findings: [rated("A")] }))).not.toContain(HEADING);
    expect(renderExecutiveReportHtml(input({ showExploitability: true }))).not.toContain(HEADING);
  });

  it("lists rated findings, highest score first, and says no rating isn't safe", () => {
    const html = renderExecutiveReportHtml(input({ showExploitability: true, findings: [rated("Lower", { score: 20, band: "theoretical" }), rated("Higher")] }));
    const section = html.slice(html.indexOf(HEADING), html.indexOf("Compliance snapshot"));
    expect(section.indexOf("Higher")).toBeLessThan(section.indexOf("Lower"));
    expect(html).toContain("<strong>Higher</strong>: Likely (medium confidence). Conditions for exploitation observed.");
    expect(html).toContain("which doesn't mean it's safe");
  });

  it("reads assessed under a non-intrusive scan, and never reproduced or confirmed", () => {
    const html = renderExecutiveReportHtml(input({ showExploitability: true, findings: [rated("Exposed file", { nonIntrusive: true })] }));
    const section = html.slice(html.indexOf(HEADING), html.indexOf("Compliance snapshot"));
    expect(section).toContain("Assessed likely");
    expect(section).toContain("no test payloads");
    expect(section).not.toMatch(/\b(reproduced|confirmed)\b/i);
  });

  it("leaves out a false positive, and escapes titles", () => {
    const triage = buildTriageIndex([triageRow("c.Gone", "false_positive")], NOW);
    const html = renderExecutiveReportHtml(input({ showExploitability: true, triage, findings: [rated("Gone"), rated("<b>Kept</b>")] }));
    const section = html.slice(html.indexOf(HEADING), html.indexOf("Compliance snapshot"));
    expect(section).not.toContain("Gone");
    expect(section).toContain("&lt;b&gt;Kept&lt;/b&gt;");
  });

  it("caps the list and counts the rest", () => {
    const findings = Array.from({ length: 12 }, (_, i) => rated(`F${i}`));
    expect(renderExecutiveReportHtml(input({ showExploitability: true, findings }))).toContain("2 more rated findings not shown.");
  });
});

describe("the Threat Watch section", () => {
  const stored = {"schema": 1, "status": "checked", "evaluatedAt": "2026-10-01T00:05:00.000Z", "threatsChecked": 3, "serviceScanFailed": false, "truncated": false, "items": [{"threatId": "t1", "slug": "nemesiis", "version": 2, "name": "NemesIIS <b>", "severity": "critical", "cves": ["CVE-2026-0001"], "kev": true, "verdict": "exposed", "assets": [{"kind": "web_host", "key": "shop.example", "verdict": "exposed", "confidence": "high", "reason": "version_in_range", "product": "IIS", "version": "10.0", "packagedBy": null, "note": null, "feature": null}]}]};

  it("lists what matched, escaped, with the verdict in words and the related finding", () => {
    const html = renderExecutiveReportHtml(
      input({ showThreatWatch: true, results: { tls: { status: "checked" }, threat_watch: stored }, findings: [f({ title: "Old IIS", severity: "high", checkId: "fp.iis", cveIds: ["CVE-2026-0001"] })] })
    );
    expect(html).toContain("<h2>Threat Watch</h2>");
    expect(html).toContain("NemesIIS &lt;b&gt;");
    expect(html).not.toContain("NemesIIS <b>");
    expect(html).toContain("Known exploited");
    expect(html).toContain("Exposed: we saw IIS 10.0, a version the fix doesn&#39;t cover.");
    expect(html).toContain("Also reported in this scan's findings: Old IIS.");
    expect(html).toContain("doesn't change the score");
  });

  it("is left out below the plan, for older scans, and while it is off", () => {
    expect(renderExecutiveReportHtml(input({ results: { threat_watch: stored } }))).not.toContain("Threat Watch");
    expect(renderExecutiveReportHtml(input({ showThreatWatch: true }))).not.toContain("Threat Watch");
    expect(renderExecutiveReportHtml(input({ showThreatWatch: true, results: { threat_watch: { ...stored, status: "off" } } }))).not.toContain("Threat Watch");
    expect(renderExecutiveReportHtml(input({ showThreatWatch: true, results: { threat_watch: { ...stored, status: "not_on_plan" } } }))).not.toContain("Threat Watch");
  });

  it("never says safe: nothing matched carries the caveat, and an error says it couldn't check", () => {
    const none = renderExecutiveReportHtml(input({ showThreatWatch: true, results: { threat_watch: { ...stored, items: [], serviceScanFailed: true } } }));
    expect(none).toContain("No published Threat Watch threats matched what this scan saw.");
    expect(none).toContain("isn&#39;t proof");
    expect(none).toContain("Couldn&#39;t check services");
    const error = renderExecutiveReportHtml(input({ showThreatWatch: true, results: { threat_watch: { ...stored, status: "error", items: [] } } }));
    expect(error).toContain("couldn't check this scan against the Threat Watch list");
  });
});
