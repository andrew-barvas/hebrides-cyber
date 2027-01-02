import { describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { renderHtmlPdf } from "./htmlPdf";
import { escapeHtml } from "./executiveReport";
import { ATTACK_ATTRIBUTION } from "./scanners/attackMap";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { fakeBucket, jpeg, jpegDataUrl } from "@/__tests__/helpers/screenshots";
import { addScreenshot, readJpeg, reportScreenshots } from "./engagementScreenshots";
import { fullCoverage } from "./engagementCoverage";
import type { ActivityEntry } from "./engagementProgress";
import { engagementPdfFileName, loadEngagementReportForPdf, loadReportBranding, readReportVersionFor, renderEngagementBoardReportHtml, renderEngagementReportHtml, withPictures, type EngagementPdfInput, type EngagementPdfItem } from "./engagementReportPdf";

const REAL_JPEG = "/9j/2wBDABQODxIPDRQSEBIXFRQYHjIhHhwcHj0sLiQySUBMS0dARkVQWnNiUFVtVkVGZIhlbXd7gYKBTmCNl4x9lnN+gXz/2wBDARUXFx4aHjshITt8U0ZTfHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHx8fHz/wAARCAAFAAgDASIAAhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAAAAX/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/8QAFAEBAAAAAAAAAAAAAAAAAAAABP/EABQRAQAAAAAAAAAAAAAAAAAAAAD/2gAMAwEAAhEDEQA/AJYBoT//2Q==";

function item(over: Partial<EngagementPdfItem> = {}): EngagementPdfItem {
  return {
    host: "a.example",
    check_id: "headers.hsts",
    severity: "medium",
    title: "Missing HSTS",
    priority: 1,
    outcome: "confirmed",
    exploitability_band: "likely",
    evidence: "No Strict-Transport-Security header on /",
    business_impact: "Visitors can be downgraded to plain HTTP.",
    remediation: "Send the header on every response.",
    analyst_note: "",
    attack_refs: [],
    retest_status: "not_retested",
    retested_at: null,
    ...over,
  };
}

function input(over: Partial<EngagementPdfInput> = {}): EngagementPdfInput {
  return {
    engagement: { reference: "ENG-2026-01", customer_name: "Acme Ltd", window_start: "2026-12-01T09:00:00Z", window_end: "2026-12-05T17:00:00Z", roe_document_ref: "RoE v2", roe_signed_at: "2026-11-28T10:00:00Z" },
    report: { status: "published", summary: "Two issues need attention.", published_at: "2026-12-10T10:00:00Z", acknowledged_at: null },
    items: [item()],
    inScope: ["a.example"],
    outOfScope: ["legacy.example"],
    now: new Date("2026-12-18T00:00:00Z"),
    ...over,
  };
}

describe("renderEngagementBoardReportHtml", () => {
  const text = (over: Partial<EngagementPdfInput> = {}) => renderEngagementBoardReportHtml(input(over)).replace(/<style>[\s\S]*?<\/style>/, "").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

  it("says why each open finding matters, and leaves the systems, evidence and fixes to the full report", () => {
    const page = text({ items: [item({ analyst_note: "Seen twice.", cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", retest_note: "Same again.", attack_refs: [{ id: "T1190", name: "Exploit Public-Facing Application" }] })] });
    expect(page).toContain("Two issues need attention.");
    expect(page).toContain("Missing HSTS");
    expect(page).toContain("Visitors can be downgraded to plain HTTP.");
    for (const left of ["a.example", "legacy.example", "No Strict-Transport-Security", "Send the header", "Seen twice.", "Same again.", "CVSS", "T1190"]) expect(page).not.toContain(left);
    expect(page).toContain("1 system was in scope, and 1 was agreed to be left out.");
    expect(page).toContain("shorter version of the full report");
  });

  it("counts what is fixed and open, and doesn't count a false positive as a risk", () => {
    const page = text({
      items: [
        item({ title: "Open one", severity: "high" }),
        item({ title: "Fixed one", severity: "high", priority: 2, retest_status: "fixed" }),
        item({ title: "Never real", severity: "critical", priority: 3, outcome: "false_positive" }),
        item({ title: "Unproven one", severity: "low", priority: 4, outcome: "not_confirmed" }),
      ],
    });
    expect(page).toContain("high 2 1 1");
    expect(page).toContain("low 1 0 1");
    expect(page).not.toContain("critical");
    expect(page).toContain("1 finding turned out to be a false positive and isn't counted here.");
    const none = text({ items: [item({ outcome: "false_positive" }), item({ outcome: "false_positive" })] });
    expect(none).toContain("No findings need attention. 2 findings turned out to be false positives and aren't counted here.");
    expect(none).not.toContain("No findings were recorded");
    expect(page).toContain("Open one");
    expect(page).not.toContain("Fixed one");
    expect(page).toMatch(/Unproven one Not confirmed/);
  });

  it("shows ten and says how many more there are", () => {
    const page = text({ items: Array.from({ length: 13 }, (_, i) => item({ title: `Finding ${i + 1}.`, priority: i + 1 })) });
    expect(page).toContain("Finding 10.");
    expect(page).not.toContain("Finding 11.");
    expect(page).toContain("And 3 more, in the full report.");
  });

  it("says when nothing was found, marks a draft, escapes markup and keeps an agency's brand", () => {
    expect(text({ items: [] })).toContain("Nothing is open.");
    const html = renderEngagementBoardReportHtml(input({ report: { status: "draft", summary: "<script>x</script>", published_at: null, acknowledged_at: null }, items: [item({ title: "<img src=x>", business_impact: "<b>y</b>" })], branding: { name: "Acme Security" } }));
    expect(html).toContain("DRAFT");
    expect(html).not.toContain("<script>x");
    expect(html).not.toContain("<img src=x>");
    expect(html).not.toContain("<b>y</b>");
    expect(html).toContain("Acme Security");
    expect(html).not.toContain("Hebrides Cyber");
  });

  it("reports testing by area, leaving out what doesn't apply", () => {
    const coverage = fullCoverage([]).map((c, i) => ({ ...c, status: i === 0 ? ("not_applicable" as const) : i < 3 ? ("done" as const) : ("not_started" as const) }));
    expect(text({ coverage })).toContain(`Testing finished in 2 of the ${coverage.length - 1} areas that applied.`);
  });

  it("prints", async () => {
    expect((await renderHtmlPdf(renderEngagementBoardReportHtml(input()))).subarray(0, 5).toString()).toBe("%PDF-");
  });

  it("knows its versions and names the file for each", () => {
    expect([undefined, "full", "board", "engineer", ["board"]].map(readReportVersionFor)).toEqual(["full", "full", "board", null, null]);
    expect(engagementPdfFileName("ENG-1", "board")).toBe("security-testing-board-summary-eng-1.pdf");
    expect(engagementPdfFileName("ENG-1")).toBe("security-testing-report-eng-1.pdf");
  });
});

describe("renderEngagementReportHtml", () => {
  it("says how we tested and what the report can't tell you, and points at the areas only when they are listed", () => {
    const html = renderEngagementReportHtml(input());
    expect(html).toContain("How we tested, and the limits");
    expect(html).toContain("No test finds everything.");
    expect(html).not.toContain("is listed above");
    expect(renderEngagementReportHtml(input({ coverage: fullCoverage([]) }))).toContain("is listed above");
  });

  it("counts only a finding that is gone as fixed", () => {
    const html = renderEngagementReportHtml(input({ items: [item({ retest_status: "fixed" }), item({ retest_status: "partly_fixed" }), item({ retest_status: "could_not_retest" })] }));
    expect(html).toContain("1 of 3 findings confirmed fixed on retest.");
    expect(html).toContain("Retest: Partly fixed");
    expect(html).toContain(`Retest: ${escapeHtml("Couldn't be tested again")}`);
  });

  it("escapes markup in every analyst and finding field", () => {
    const html = renderEngagementReportHtml(
      input({
        report: { status: "published", summary: "<script>alert(1)</script>", published_at: null, acknowledged_at: null },
        items: [item({ title: "<img src=x onerror=alert(1)>", evidence: "<b>x</b>", analyst_note: "<i>y</i>" })],
      }),
    );
    expect(html).not.toContain("<script>alert(1)</script>");
    expect(html).not.toContain("<img src=x");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain("&lt;b&gt;x&lt;/b&gt;");
  });

  it("marks a draft", () => {
    expect(renderEngagementReportHtml(input({ report: { status: "draft", summary: "", published_at: null, acknowledged_at: null } }))).toContain("DRAFT");
    expect(renderEngagementReportHtml(input())).not.toContain("DRAFT");
  });

  it("names Hebrides Cyber only without Agency branding", () => {
    expect(renderEngagementReportHtml(input())).toContain("Hebrides Cyber");
    const branded = renderEngagementReportHtml(input({ branding: { name: "Island IT", logoUrl: "https://cdn.example/logo.png" } }));
    expect(branded).toContain("Island IT");
    expect(branded).toContain("https://cdn.example/logo.png");
    expect(branded).not.toMatch(/hebrides/i);
  });

  it("drops a logo that isn't a plain https URL", () => {
    expect(renderEngagementReportHtml(input({ branding: { name: "Island IT", logoUrl: "javascript:alert(1)" } }))).not.toContain("javascript:");
  });

  it("counts findings by severity and outcome, and how many were fixed on retest", () => {
    const html = renderEngagementReportHtml(
      input({
        items: [
          item({ priority: 1, severity: "high", outcome: "confirmed", retest_status: "fixed" }),
          item({ priority: 2, severity: "high", outcome: "not_tested" }),
          item({ priority: 3, severity: "low", outcome: "false_positive" }),
        ],
      }),
    );
    expect(html).toContain("<tr><td><b>high</b></td><td>1</td><td>0</td><td>1</td><td>0</td><td><b>2</b></td></tr>");
    expect(html).toContain("1 of 3 findings confirmed fixed on retest.");
  });

  it("lists out-of-scope systems and the rules of engagement", () => {
    const html = renderEngagementReportHtml(input());
    expect(html).toContain("legacy.example");
    expect(html).toContain("RoE v2");
  });

  it("credits MITRE only when a finding carries ATT&CK references", () => {
    expect(renderEngagementReportHtml(input())).not.toContain(escapeHtml(ATTACK_ATTRIBUTION));
    const html = renderEngagementReportHtml(input({ items: [item({ attack_refs: [{ id: "T1190", name: "Exploit Public-Facing Application" }] })] }));
    expect(html).toContain("T1190 Exploit Public-Facing Application");
    expect(html).toContain(escapeHtml(ATTACK_ATTRIBUTION));
  });

  it("keeps the line breaks in an item's evidence, fix and note", () => {
    const html = renderEngagementReportHtml(input({ items: [item({ remediation: "1. Update the server.\n2. Restart it.", evidence: "Seen on /a\nSeen on /b", analyst_note: "One\r\nTwo" })] }));
    expect(html).toContain("1. Update the server.<br>2. Restart it.");
    expect(html).toContain("Seen on /a<br>Seen on /b");
    expect(html).toContain("One<br>Two");
  });

  const SHOT = { id: "s1", caption: "The <b>order</b> page", sha256: "a".repeat(64), width: 1600, height: 800, created_at: "2026-12-04T00:00:00Z", deleted_at: null };

  it("shows each screenshot with its caption, and says which are missing or deleted", () => {
    const src = jpegDataUrl();
    const html = renderEngagementReportHtml(input({ items: [item({ screenshots: [{ ...SHOT, src }, { ...SHOT, id: "s2", src: null }, { ...SHOT, id: "s3", caption: "", deleted_at: "2027-01-02T00:00:00Z" }] })] }));
    expect(html).toContain(`<img style="width: 620px" src="${src}" alt="The &lt;b&gt;order&lt;/b&gt; page" />`);
    expect(html).toContain("This screenshot could not be loaded.");
    expect(html).toContain("A screenshot was deleted on 2027-01-02.");
    // Tall ones are made narrower, so one never fills a page.
    expect(renderEngagementReportHtml(input({ items: [item({ screenshots: [{ ...SHOT, width: 500, height: 2000, src }] })] }))).toContain("width: 120px");
    const board = renderEngagementBoardReportHtml(input({ items: [item({ screenshots: [{ ...SHOT, src }] })] }));
    expect(board).not.toMatch(/data:image|order page|Screenshot/);
  });

  it("prints the picture into the PDF", async () => {
    const src = `data:image/jpeg;base64,${REAL_JPEG}`;
    const pdf = await renderHtmlPdf(renderEngagementReportHtml(input({ items: [item({ screenshots: [{ ...SHOT, src }] })] })));
    expect(pdf.toString("latin1")).toContain("/Subtype /Image");
  });

  it("loads the pictures for the PDF, and leaves a gap to explain when one can't be", async () => {
    vi.stubEnv("CREDENTIALS_ENC_KEY", Buffer.alloc(32, 7).toString("base64"));
    const logged = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const db = fakeDb({ engagement_findings: [{ id: "f1", engagement_id: "e1", host: "a.example", check_id: "headers.hsts", status: "confirmed" }] }, { engagement_screenshots: { deleted_at: null } });
    const files = fakeBucket();
    const admin = { from: db.from, storage: files.storage } as unknown as SupabaseClient;
    const picture = readJpeg(jpeg());
    if (!picture.ok) throw new Error(picture.error);
    for (let i = 0; i < 2; i++) await addScreenshot(admin, { engagementId: "e1", findingId: "f1", owner: "o1", callerId: "a1", caption: "C", picture: picture.picture });
    files.objects.delete(db.tables.engagement_screenshots[1].object_key as string);
    const shots = await reportScreenshots(admin, "e1");
    if (!shots.ok) throw new Error(shots.error.message);
    const loaded = { ...input({ items: [item({ screenshots: shots.data("a.example", "headers.hsts") })] }), owner: "o1", engagementId: "e1" };
    const [first, second] = (await withPictures(admin, loaded)).items[0].screenshots!;
    expect(first.src).toBe(jpegDataUrl());
    expect(second.src).toBeNull();
    expect(logged).toHaveBeenCalledTimes(1);
    logged.mockRestore();
  });

  it("says so when nothing was found", () => {
    expect(renderEngagementReportHtml(input({ items: [] }))).toContain("No findings were recorded");
  });

  it("prints to a PDF with non-Latin text and emoji in it", async () => {
    const pdf = await renderHtmlPdf(renderEngagementReportHtml(input({ items: [item({ analyst_note: "Zoë ✓ 漢字 🙂" })] })));
    expect(pdf.subarray(0, 4).toString()).toBe("%PDF");
  });
});

describe("what was tested, and whether defences noticed", () => {
  const entry = (over: Partial<ActivityEntry>): ActivityEntry => ({
    id: "a1", host: "a.example", area: "ATHN", kind: "manual", description: "Repeated failed sign-ins", source_ip: null, started_at: "2026-12-02T09:00:00+00:00", ended_at: null,
    shared_at: "2026-12-05T00:00:00Z", response: null, noticed_at: null, response_note: "", responded_at: null, ...over,
  });

  it("lists every area, with the reason one doesn't apply and none left looking tested", () => {
    const html = renderEngagementReportHtml(input({ coverage: fullCoverage([{ area: "ATHN", status: "done", note: "" }, { area: "APIT", status: "not_applicable", note: "There is <no> API" }]) }));
    expect(html).toContain("What was tested");
    expect(html).toContain("There is &lt;no&gt; API");
    expect(html).toContain("Not tested");
    expect(renderEngagementReportHtml(input())).not.toContain("What was tested");
  });

  it("puts each list under its own heading, naming its guide", () => {
    const one = renderEngagementReportHtml(input({ coverage: fullCoverage([]) }));
    expect(one).toContain("By area, following the OWASP Web Security Testing Guide.");
    expect(one).not.toContain("<h3>Web application</h3>");
    const two = renderEngagementReportHtml(input({ coverage: fullCoverage([], ["web", "cloud"]) }));
    expect(two).toContain("<h3>Web application</h3>");
    expect(two).toContain("<h3>Cloud account</h3>");
    expect(two).toContain("following the main areas of the CIS Foundations Benchmarks.");
  });

  it("gives the result and what to improve, once the customer has answered", () => {
    expect(renderEngagementReportHtml(input({ activity: [entry({})] }))).not.toContain("Did your defences notice?");
    const html = renderEngagementReportHtml(input({ activity: [entry({ response: "alerted", noticed_at: "2026-12-02T09:20:00Z" }), entry({ response: "not_noticed", description: "<b>x</b>" }), entry({})] }));
    expect(html).toContain("noticed 1 of the 2 tests you could check (50%). Half were noticed within 20 minutes.");
    expect(html).toContain("1 still to be checked.");
    expect(html).toContain("2026-12-02 09:00");
    expect(html).toContain("Where to improve first");
    expect(html).toContain("&lt;b&gt;x&lt;/b&gt;");
    expect(renderEngagementReportHtml(input({ activity: [entry({ response: "unsure" })] }))).toContain("None of the answers could be scored.");
  });

  it("shows a CVSS score only for a vector it can read", () => {
    expect(renderEngagementReportHtml(input({ items: [item({ cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" })] }))).toContain("CVSS 3.1 9.8");
    expect(renderEngagementReportHtml(input({ items: [item({ cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" })] }))).toContain("CVSS 4.0 9.3 (CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N)");
    expect(renderEngagementReportHtml(input({ items: [item({ cvss_vector: "nonsense" })] }))).not.toContain("CVSS");
  });

  it("lists a finding's related controls by framework, and says what they aren't", () => {
    const control_refs = [{ framework: "iso-27001" as const, framework_name: "ISO 27001", control: "A.9 <Access>" }, { framework: "iso-27001" as const, framework_name: "ISO 27001", control: "A.12" }];
    const html = renderEngagementReportHtml(input({ items: [item({ control_refs })] }));
    expect(html).toContain("ISO 27001: A.9 &lt;Access&gt;, A.12");
    expect(html).toContain("Related controls, not an assessment against them.");
    expect(renderEngagementReportHtml(input())).not.toContain("Related controls");
    expect(renderEngagementBoardReportHtml(input({ items: [item({ control_refs })] }))).not.toContain("ISO 27001");
  });

  it("says on the first page which kept copy it matches", () => {
    const keptVersion = (matches: boolean | null) => ({ version: 3, sha256: "a".repeat(64), matches });
    for (const render of [renderEngagementReportHtml, renderEngagementBoardReportHtml]) {
      expect(render(input({ keptVersion: keptVersion(true) }))).toContain("The report as kept in version 3.");
      expect(render(input({ keptVersion: keptVersion(false) }))).toContain("The record has changed since version 3, the last copy kept.");
      expect(render(input({ keptVersion: keptVersion(null) }))).toContain("The file kept as version 3 has been deleted, so this can&#39;t be compared with it.");
      expect(render(input())).not.toMatch(/version \d/i);
    }
  });

  it("prints with both sections in", async () => {
    const pdf = await renderHtmlPdf(renderEngagementReportHtml(input({ coverage: fullCoverage([]), activity: [entry({ response: "logged" })] })));
    expect(pdf.subarray(0, 4).toString()).toBe("%PDF");
  });
});

describe("loadEngagementReportForPdf", () => {
  const seeded = () =>
    fakeDb({
      engagement_reports: [{ id: "r1", engagement_id: "e1", owner: "o1", status: "published", summary: "S", published_at: null, acknowledged_at: null }],
      engagements: [{ id: "e1", reference: "ENG-1" }],
      engagement_scope_hosts: [{ engagement_id: "e1", host: "b.example", included: true, removed_at: null }, { engagement_id: "e1", host: "a.example", included: true, removed_at: null }, { engagement_id: "e1", host: "x.example", included: false, removed_at: null }],
      engagement_report_items: [{ report_id: "r1", included: true, priority: 1, title: "In", attack_refs: null }, { report_id: "r1", included: false, priority: 2, title: "Out" }],
      engagement_coverage: [{ engagement_id: "e1", area: "ATHN", status: "done", note: "" }],
      engagement_activity: [{ id: "a1", engagement_id: "e1", started_at: "2026-12-02T09:00:00Z", shared_at: null, response: null }],
    });
  const load = (db: ReturnType<typeof fakeDb>, id = "r1") => loadEngagementReportForPdf(db as unknown as SupabaseClient, id);

  it("gathers included items, sorted scope, coverage, and only shared log entries", async () => {
    const got = await load(seeded());
    expect(got).toMatchObject({ owner: "o1", inScope: ["a.example", "b.example"], outOfScope: ["x.example"], activity: [], items: [{ title: "In", attack_refs: [] }] });
    expect(got?.coverage?.find((c) => c.area === "ATHN")?.status).toBe("done");
    expect(await load(seeded(), "none")).toBeNull();
  });

  it("says what became of the scanner results, as saved when it was published", async () => {
    const db = seeded();
    db.tables.engagement_reports[0].scanner_results = { total: 3, confirmed: 1, ruled_out: { false_alarm: 2, duplicate: 0, not_a_problem: 0, not_reproduced: 0 }, withdrawn: 0, information: 0, open: 0 };
    const { scannerResults } = (await load(db))!;
    const html = renderEngagementReportHtml(input({ scannerResults }));
    expect(html).toContain("We checked 3 scanner results: 1 confirmed, 2 ruled out.");
    expect(html).toContain("Ruled out: 2 false alarms.");
    expect(renderEngagementReportHtml(input())).not.toContain("scanner result");
  });

  it("gives the agreed speed limit, and names what was left out to keep to it as not run", async () => {
    const db = seeded();
    Object.assign(db.tables.engagements[0], { max_requests_per_second: 5, speed_checks_not_run: ["nmap", "sqlmap", "zap"] });
    const { engagement } = (await load(db))!;
    const html = renderEngagementReportHtml(input({ engagement: { ...input().engagement, max_requests_per_second: engagement.max_requests_per_second, speed_checks_not_run: engagement.speed_checks_not_run } }));
    expect(html).toContain("no more than 5 requests a second to each system");
    expect(html).toMatch(/Not run, because they can&#39;t be held to that speed/);
    for (const name of ["Network services", "Database injection check", "Web application scan"]) expect(html).toContain(`<li>${name}</li>`);
    expect(html).toContain("doesn&#39;t mean they found nothing");
    const none = renderEngagementReportHtml(input({ engagement: { ...input().engagement, max_requests_per_second: 5, speed_checks_not_run: [] } }));
    expect(none).not.toContain("Not run, because");
    expect(renderEngagementReportHtml(input())).not.toContain("requests a second");
  });

  it("lists the attack tools that kept to the speed limit, and any it cut short as unfinished", () => {
    const html = renderEngagementReportHtml(input({ engagement: { ...input().engagement, max_requests_per_second: 2, speed_checks_not_run: ["nmap", "ran:dalfox", "ran:sqlmap", "unfinished:sqlmap"] } }));
    expect(html).toMatch(/Attack tools that ran, held to that speed<\/b><\/p><ul><li>Cross-site scripting check<\/li><\/ul>/);
    expect(html).toMatch(/Started but not finished[^]*?<ul><li>Database injection check<\/li><\/ul>/);
    expect(html).not.toContain("Another check");
    expect(html).toContain("finding nothing with these doesn&#39;t mean nothing is there");
  });

  it("says a system was taken out part-way and when, never that it wasn't tested", async () => {
    const db = seeded();
    db.tables.engagement_scope_hosts.push({ engagement_id: "e1", host: "out.example", included: false, removed_at: null, taken_out_at: "2026-12-03T10:00:00Z" });
    const got = (await load(db))!;
    expect(got).toMatchObject({ outOfScope: ["x.example"], takenOut: [{ host: "out.example", at: "2026-12-03T10:00:00Z" }] });
    const html = renderEngagementReportHtml(input({ takenOut: got.takenOut }));
    expect(html).toContain("Taken out part-way");
    expect(html).toMatch(/out\.example, 2026-12-03/);
    expect(renderEngagementReportHtml(input())).not.toContain("Taken out part-way");
  });

  it("dates each change to the scope once a system has joined part-way", async () => {
    const db = seeded();
    const kept = (version: number, kind: string, host: string | null, day: number) => ({ engagement_id: "e1", version, kind, host, created_at: `2026-12-0${day}T10:00:00Z` });
    db.tables.engagement_scope_versions = [kept(1, "authorised", null, 1), kept(2, "taken_out", "back.example", 2), kept(3, "put_back", "back.example", 3), kept(4, "added", "new.example", 4)];
    const got = (await load(db))!;
    expect(got.scopeChanges).toEqual([
      { host: "back.example", change: "taken_out", at: "2026-12-02T10:00:00Z" },
      { host: "back.example", change: "put_back", at: "2026-12-03T10:00:00Z" },
      { host: "new.example", change: "added", at: "2026-12-04T10:00:00Z" },
    ]);
    const html = renderEngagementReportHtml(input({ scopeChanges: got.scopeChanges }));
    expect(html).toContain("Changed part-way");
    expect(html).toMatch(/new\.example, added 2026-12-04/);
    expect(html).toMatch(/back\.example, put back 2026-12-03/);
    // The list of systems taken out already says it when nothing joined.
    expect(renderEngagementReportHtml(input({ scopeChanges: got.scopeChanges!.slice(0, 1) }))).not.toContain("Changed part-way");
    expect(renderEngagementReportHtml(input())).not.toContain("Changed part-way");
  });

  it("gives a confirmed finding its related controls", async () => {
    const db = seeded();
    Object.assign(db.tables.engagement_report_items[0], { host: "a.example", check_id: "manual:1", outcome: "confirmed" });
    db.tables.engagement_findings = [{ engagement_id: "e1", host: "a.example", check_id: "manual:1", area: "ATHN" }];
    expect((await load(db))?.items[0].control_refs?.length).toBeGreaterThan(0);
    db.failing.engagement_findings = { message: "down" };
    await expect(load(db)).rejects.toThrow("down");
  });

  it.each(["engagement_reports", "engagements", "engagement_coverage", "engagement_activity"])("throws when %s can't be read, rather than printing a report with a hole in it", async (table) => {
    const db = seeded();
    db.failing[table] = { message: "down" };
    await expect(load(db)).rejects.toThrow("down");
  });
});

describe("the tests in each area", () => {
  const tests = { total: 4, done: 3, notTested: 1, reasons: ["No <second> account"] };

  it("are counted under the area, with why any weren't done", () => {
    const html = renderEngagementReportHtml(input({ coverage: fullCoverage([{ area: "ATHZ", status: "done", note: "" }]).map((c) => (c.area === "ATHZ" ? { ...c, tests } : c)) }));
    expect(html).toContain("3 of 4 tests done. 1 not tested: No &lt;second&gt; account.");
    expect(html.match(/tests? done/g)).toHaveLength(1);
  });

  it("come from the engagement's checklist, and never bring a note", async () => {
    const db = fakeDb({
      engagement_reports: [{ id: "r1", engagement_id: "e1", owner: "o1", status: "published", summary: "S" }],
      engagements: [{ id: "e1", reference: "ENG-1" }],
      engagement_checklist: [{ engagement_id: "e1", test_id: "WSTG-ERRH-01", status: "passed", reason: "", note: "private words" }],
    });
    const load = () => loadEngagementReportForPdf(db as unknown as SupabaseClient, "r1");
    const got = await load();
    expect(got?.coverage?.find((c) => c.area === "ERRH")?.tests).toEqual({ total: 2, done: 1, notTested: 0, reasons: [] });
    expect(JSON.stringify(got)).not.toContain("private words");
    db.failing.engagement_checklist = { message: "down" };
    await expect(load()).rejects.toThrow("down");
  });
});

describe("engagementPdfFileName", () => {
  it("makes the reference filename-safe", () => {
    expect(engagementPdfFileName("ENG 2026/01 (Acme)")).toBe("security-testing-report-eng-2026-01-acme.pdf");
    expect(engagementPdfFileName("///")).toBe("security-testing-report.pdf");
  });
});

describe("loadReportBranding", () => {
  function db(row: unknown) {
    const b: Record<string, unknown> = { select: () => b, eq: () => b, maybeSingle: async () => ({ data: row, error: null }) };
    return { from: () => b } as unknown as SupabaseClient;
  }

  it("brands an active Agency account that has set a name or logo", async () => {
    expect(await loadReportBranding(db({ plan: "agency", status: "active", brand_logo_url: null, brand_name: "Island IT" }), "o")).toEqual({ logoUrl: undefined, name: "Island IT" });
  });

  it("throws when it can't be read, rather than hand over an unbranded report", async () => {
    const b: Record<string, unknown> = { select: () => b, eq: () => b, maybeSingle: async () => ({ data: null, error: { message: "down" } }) };
    await expect(loadReportBranding({ from: () => b } as unknown as SupabaseClient, "o")).rejects.toThrow("down");
  });

  it("doesn't brand a lapsed Agency account, a Pro account, or one with nothing set", async () => {
    expect(await loadReportBranding(db({ plan: "agency", status: "past_due", brand_logo_url: null, brand_name: "Island IT" }), "o")).toBeUndefined();
    expect(await loadReportBranding(db({ plan: "pro", status: "active", brand_logo_url: null, brand_name: "Island IT" }), "o")).toBeUndefined();
    expect(await loadReportBranding(db({ plan: "agency", status: "active", brand_logo_url: null, brand_name: null }), "o")).toBeUndefined();
  });
});
