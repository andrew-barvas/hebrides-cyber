import { describe, expect, it } from "vitest";
import { fullCoverage } from "./engagementCoverage";
import { addedProblems, checkReport, type CheckFinding, type CheckInput, type CheckItem } from "./engagementReportCheck";

const HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"; // 7.5
const CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"; // 9.8

const item = (over: Partial<CheckItem> = {}): CheckItem => ({
  id: "i1", host: "shop.example", check_id: "manual:1", severity: "high", title: "Orders can be read by other customers", included: true, outcome: "confirmed",
  evidence: "Customer A opened customer B's order.", business_impact: "Names and addresses are exposed.", remediation: "Check who owns an order before showing it.",
  analyst_note: "", cvss_vector: HIGH, retest_status: "not_retested", ...over,
});
const finding = (over: Partial<CheckFinding> = {}): CheckFinding => ({ id: "f1", host: "shop.example", check_id: "manual:1", severity: "high", title: "Orders can be read by other customers", status: "confirmed",
  cvss_vector: HIGH, evidence: "Customer A opened customer B's order.", business_impact: "Names and addresses are exposed.", remediation: "Check who owns an order before showing it.", updated_at: "2026-12-05T00:00:00Z", ...over });
const input = (over: Partial<CheckInput> = {}): CheckInput => ({
  state: "reported",
  windowStart: "2026-12-01T00:00:00Z",
  evidenceDeleted: false,
  reportId: "r1",
  reportCreatedAt: "2026-12-10T00:00:00Z",
  summary: "We tested the shop and found 1 issue. Testing was limited to the shop itself.",
  items: [item()],
  findings: [finding()],
  coverage: fullCoverage([]).map((c) => ({ ...c, status: "done" as const })),
  checklist: [],
  logEntries: 3,
  leftovers: [],
  scanned: [],
  scope: [{ host: "shop.example", included: true, removed_at: null }],
  ...over,
});
const check = (over: Partial<CheckInput> = {}) => checkReport(input(over));
const must = (over: Partial<CheckInput> = {}) => check(over).must_fix.map((p) => p.rule);
const look = (over: Partial<CheckInput> = {}) => check(over).worth_a_look.map((p) => p.rule);
const summary = (text: string) => ({ summary: `${text} Testing was limited to the shop.` });

it("won't pass an area marked done while its checklist has tests left", () => {
  const checklist = [{ test_id: "WSTG-ERRH-01", status: "passed", reason: "", note: "" }] as unknown as CheckInput["checklist"];
  expect(must({ checklist })).toEqual(["test_areas"]);
});

it("has nothing to say about a finished report", () => {
  expect(check()).toEqual({ must_fix: [], worth_a_look: [] });
});

describe("something we added to their systems", () => {
  const left = (over: object = {}) => ({ id: "l1", host: "shop.example", kind: "account" as const, what: "test-1", how_to_remove: "", status: "there" as const, status_at: "2026-12-10T00:00:00Z", created_at: "2026-12-10T00:00:00Z", ...over });

  it("stops publishing while it is still there, in every state, and names it", () => {
    expect(check({ leftovers: [left()] }).must_fix).toEqual([expect.objectContaining({ rule: "left_behind", to: "engagement-left-behind", text: expect.stringContaining('"test-1" on shop.example') })]);
    for (const state of ["aborted", "closed"] as const) expect(must({ state, leftovers: [left()] })).toContain("left_behind");
  });

  it("doesn't once it is removed, or the customer has been asked to", () => {
    for (const status of ["removed", "asked", "customer_removed"] as const) expect(must({ leftovers: [left({ status })] })).toEqual([]);
  });
});

describe("what already stopped publishing", () => {
  it("is listed first, in the same words", () => {
    expect(check({ state: "in_window" }).must_fix[0].text).toMatch(/once testing has finished/);
    expect(check({ summary: " " }).must_fix[0]).toMatchObject({ rule: "not_ready", to: "report-summary-r1" });
    expect(check({ coverage: fullCoverage([]) }).must_fix[0]).toMatchObject({ rule: "test_areas", text: expect.stringMatching(/^Account for every test area first/) });
    expect(must({ state: "aborted", coverage: fullCoverage([]) })).toEqual([]);
  });
});

describe("a confirmed finding", () => {
  it.each([["evidence"], ["business_impact"], ["remediation"]] as const)("needs its %s, and links to that box", (field) => {
    for (const empty of ["", "  ", "N/A", "TBC"]) expect(check({ items: [item({ [field]: empty })] }).must_fix).toEqual([expect.objectContaining({ rule: "incomplete", to: `${field}-i1` })]);
  });

  it("can be shown by a screenshot instead of words, but nothing else can be", () => {
    expect(must({ items: [item({ evidence: "", pictures: 1 })] })).toEqual([]);
    expect(must({ items: [item({ evidence: "", pictures: 0 })] })).toEqual(["incomplete"]);
    // Words left to fill in would still be printed beside the picture.
    expect(must({ items: [item({ evidence: "TBC", pictures: 1 })] })).toEqual(["incomplete"]);
    expect(must({ items: [item({ remediation: "", pictures: 1 })] })).toEqual(["incomplete"]);
  });

  it("isn't asked for anything when left out, not confirmed, or once its evidence was deleted on its date", () => {
    expect(must({ items: [item({ included: false, evidence: "" })] })).toEqual([]);
    expect(must({ items: [item({ outcome: "false_positive", evidence: "", business_impact: "", remediation: "" })] })).toEqual([]);
    expect(must({ evidenceDeleted: true, items: [item({ evidence: "" })] })).toEqual([]);
    expect(must({ evidenceDeleted: true, items: [item({ remediation: "" })] })).toEqual(["incomplete"]);
  });

  it("needs only evidence when it is for information", () => {
    const over = { severity: "info" as const, cvss_vector: null, business_impact: "", remediation: "" };
    expect(must({ items: [item(over)], findings: [finding(over)] })).toEqual([]);
  });

  it("has to be in the report, and is queried when somebody left it out", () => {
    expect(check({ items: [] }).must_fix).toEqual([expect.objectContaining({ rule: "missing_finding" })]);
    expect(look({ items: [item({ included: false })] })).toContain("left_out");
    // Neither can be put right by building the report again.
    expect(must({ items: [], evidenceDeleted: true })).toEqual([]);
    expect(must({ items: [], findings: Array.from({ length: 201 }, (_, i) => finding({ id: `f${i}`, check_id: `manual:${i}` })) })).toEqual([]);
  });

  it("can't still be called confirmed after we withdrew it", () => {
    expect(check({ findings: [finding({ status: "withdrawn" })] }).must_fix).toEqual([expect.objectContaining({ rule: "withdrawn", to: "outcome-i1" })]);
    expect(must({ findings: [finding({ status: "withdrawn" })], items: [item({ outcome: "false_positive" })] })).toEqual([]);
  });
});

describe("a finding changed after the report was drafted", () => {
  const after = "2026-12-12T00:00:00Z";
  it.each([
    ["title", { title: "Orders can be read by anyone" }],
    ["severity", { severity: "critical" as const }],
    ["CVSS score", { cvss_vector: CRITICAL }],
    ["CVSS score", { cvss_vector: null }],
  ])("stops an old %s, which only a rebuild can bring up to date, and says what that costs", (name, over) => {
    const [problem, ...others] = check({ findings: [finding({ ...over, updated_at: after })] }).must_fix;
    expect(others).toEqual([]);
    expect(problem).toMatchObject({ rule: "out_of_date", to: "engagement-report", text: expect.stringContaining(name) });
    expect(problem.text).toMatch(/replaces the summary and every change you made to the findings in the report/);
  });

  it.each(["evidence", "business_impact", "remediation"] as const)("queries different %s, which may be the analyst's own wording", (field) => {
    const changed = { findings: [finding({ [field]: "Something else.", updated_at: after })] };
    expect(must(changed)).toEqual([]);
    expect(check(changed).worth_a_look).toEqual([expect.objectContaining({ rule: "out_of_date", to: `${field}-i1` })]);
    // The finding hasn't changed since the first draft, so the report was reworded on purpose.
    expect(look({ findings: [finding({ [field]: "Something else." })] })).toEqual([]);
    // Written the same way but for line endings and spaces.
    expect(look({ items: [item({ [field]: "One.\nTwo." })], findings: [finding({ [field]: "One.\r\nTwo. ", updated_at: after })] })).toEqual([]);
  });

  it("says nothing when the item isn't confirmed or is left out, or the evidence was deleted", () => {
    const findings = [finding({ title: "New", evidence: "", updated_at: after })];
    expect(must({ findings, items: [item({ outcome: "not_confirmed" })] })).toEqual([]);
    expect(must({ findings, items: [item({ included: false })] })).toEqual([]);
    expect(must({ findings, evidenceDeleted: true })).toEqual([]);
    // A draft isn't what the report copied, and rebuilding wouldn't bring it in.
    expect(must({ findings: [finding({ title: "New", status: "draft" })] })).toEqual([]);
  });
});

describe("severity against CVSS", () => {
  it("passes a match, queries one step, and stops two", () => {
    const both = (over: { severity: "critical" | "medium" | "low"; cvss_vector: string | null }) => ({ items: [item(over)], findings: [finding(over)] });
    expect(look(both({ severity: "critical", cvss_vector: HIGH }))).toEqual(["cvss_band"]);
    expect(must(both({ severity: "critical", cvss_vector: HIGH }))).toEqual([]);
    expect(check(both({ severity: "medium", cvss_vector: CRITICAL })).must_fix).toEqual([expect.objectContaining({ rule: "cvss_band", to: "f1-severity" })]);
    expect(must(both({ severity: "low", cvss_vector: null }))).toEqual([]);
    expect(check(both({ severity: "medium", cvss_vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" })).must_fix).toEqual([expect.objectContaining({ rule: "cvss_band" })]);
  });

  it("only queries it on a closed engagement, whose findings can't change", () => {
    const closed = { state: "closed" as const, items: [item({ severity: "low", cvss_vector: CRITICAL })], findings: [finding({ severity: "low", cvss_vector: CRITICAL })] };
    expect(must(closed)).toEqual([]);
    expect(look(closed)).toEqual(["cvss_band"]);
  });
});

describe("text left unfinished", () => {
  it.each(["TODO: explain", "Impact TBC", "lorem ipsum dolor", "Turn it off on [the system].", "Write to [an email address]", "[insert impact]", "[client name] loses orders"])("stops %s", (text) => {
    expect(check({ items: [item({ business_impact: text })] }).must_fix).toEqual([expect.objectContaining({ rule: "placeholder", to: "business_impact-i1" })]);
    expect(must({ summary: `Limits apply. ${text}` })).toContain("placeholder");
  });

  it.each(['Remove the "TODO" from the page source.', "Delete TODO comments before release.", "Use [::1] or [host]:443.", "Add this to the to-do list."])("leaves %s alone", (text) => {
    expect(must({ items: [item({ remediation: text })] })).toEqual([]);
  });

  it("reads evidence as a quotation, where only our own placeholders count", () => {
    expect(must({ items: [item({ evidence: "The page source says TODO: remove test login." })] })).toEqual([]);
    expect(must({ items: [item({ evidence: "The default page shows lorem ipsum." })] })).toEqual([]);
    expect(must({ items: [item({ evidence: "Seen on [the system]." })] })).toEqual(["placeholder"]);
    expect(must({ items: [item({ evidence: "The key was [hidden: looks like a secret]." })] })).toEqual([]);
  });

  it("covers the reason an area doesn't apply, which the customer reads", () => {
    const [first, ...rest] = input().coverage;
    expect(check({ coverage: [{ ...first, status: "not_applicable", note: "TBC" }, ...rest] }).must_fix).toEqual([expect.objectContaining({ rule: "placeholder", to: "engagement-test-areas" })]);
  });

  it("can't demand a new title on a closed engagement", () => {
    const title = "Old TLS on [the system]";
    const [items, findings] = [[item({ title })], [finding({ title })]];
    expect(check({ items, findings }).must_fix).toEqual([expect.objectContaining({ rule: "placeholder", to: "f1-title" })]);
    expect(must({ state: "closed", items, findings })).toEqual([]);
    expect(look({ state: "closed", items, findings })).toEqual(["placeholder"]);
  });
});

describe("secrets", () => {
  it("stops anything that looks like one, without repeating it", () => {
    const secret = "password: Winter2026!";
    const { must_fix } = check({ items: [item({ evidence: `Signed in with ${secret}` })] });
    expect(must_fix).toEqual([expect.objectContaining({ rule: "secret", to: "evidence-i1" })]);
    expect(JSON.stringify(must_fix)).not.toContain("Winter2026");
    const [first, ...rest] = input().coverage;
    expect(must({ coverage: [{ ...first, note: secret }, ...rest] })).toEqual(["secret"]);
    expect(must(summary(`The ${secret} worked.`))).toEqual(["secret"]);
    expect(must({ items: [item(), item({ id: "i2", check_id: "x", severity: "low", included: false, evidence: secret })] })).toEqual([]);
  });
});

describe("the agreed scope", () => {
  it("stops a finding on a system that was never in it, or was ruled out", () => {
    const elsewhere = { items: [item({ host: "other.example" })], findings: [] };
    expect(check(elsewhere).must_fix).toEqual([expect.objectContaining({ rule: "out_of_scope", to: "included-i1" })]);
    expect(must({ ...elsewhere, scope: [{ host: "other.example", included: false, removed_at: null }] })).toEqual(["out_of_scope"]);
    expect(must({ ...elsewhere, scope: [{ host: "other.example", included: true, removed_at: "2026-11-20T00:00:00Z" }] })).toEqual(["out_of_scope"]);
    // Taken out while testing ran: it belongs in the report, which says when.
    expect(check({ ...elsewhere, scope: [{ host: "other.example", included: true, removed_at: "2026-12-03T00:00:00Z" }, { host: "other.example", included: false, removed_at: null, taken_out_at: "2026-12-03T00:00:00Z" }] })).toEqual({ must_fix: [], worth_a_look: [] });
    expect(must({ ...elsewhere, items: [item({ host: "other.example", included: false })] })).toEqual([]);
  });

  it("queries one on a system taken out after testing began", () => {
    const scope = [{ host: "shop.example", included: true, removed_at: "2026-12-04T00:00:00Z" }];
    expect(must({ scope })).toEqual([]);
    expect(look({ scope })).toEqual(["out_of_scope"]);
  });
});

describe("promises a test can't keep", () => {
  it.each(["The shop is now fully secure.", "The shop is 100% secure.", "The site is unhackable.", "We guarantee the shop.", "The shop is guaranteed to be safe."])("stops %s", (text) => {
    expect(must(summary(text))).toEqual(["promise"]);
  });

  it.each(["No test can show that a system is fully secure.", "The shop isn't fully secure.", "We can't guarantee that every flaw was found.", "No vulnerabilities were found in the checkout.", "The certificate had expired."])("accepts %s", (text) => {
    expect(must(summary(text))).toEqual([]);
    expect(look(summary(text))).toEqual([]);
  });

  it.each(["The shop has no vulnerabilities.", "The hosting company is certified.", "A fix is guaranteed."])("queries %s", (text) => {
    expect(must(summary(text))).toEqual([]);
    expect(look(summary(text))).toEqual(["promise"]);
  });

  it("only queries it in the advice on a finding", () => {
    const items = [item({ remediation: "Once patched the server is completely secure." })];
    expect(must({ items })).toEqual([]);
    expect(look({ items })).toEqual(["promise"]);
    expect(look({ items: [item({ remediation: "Upgrade to 3.2, which has no known vulnerabilities." })] })).toEqual([]);
  });
});

describe("numbers in the summary", () => {
  const three = [item(), item({ id: "i2", check_id: "b", severity: "low", cvss_vector: null }), item({ id: "i3", check_id: "c", severity: "low", cvss_vector: null, outcome: "false_positive" })];
  it.each(["Testing of the 2 systems in scope found 5 issues.", "We identified four security issues.", "It has 2 critical and 1 low findings.", "Testing found 3 issues: 2 high and 1 low.", "No issues were found."])("queries %s", (text) => {
    expect(look({ items: three, ...summary(text) })).toEqual(["count"]);
  });
  it.each(["We found 3 issues.", "We found two issues.", "One high finding needs fixing now.", "The first two findings matter most.", "It scores 9.8 critical.", "We found 3 issues: 1 high and 2 low.", "Fix it within 5 high street days.", "Testing took 4 days."])("accepts %s", (text) => {
    expect(look({ items: three, ...summary(text) })).toEqual([]);
  });
});

describe("the rest of the record", () => {
  it("queries drafts, whichever way they were found, without asking for them to be confirmed", () => {
    const findings = [finding(), finding({ id: "f2", check_id: "manual:2", status: "draft", severity: "medium" }), finding({ id: "f3", check_id: "manual:3", status: "draft", severity: "info" })];
    const got = check({ findings });
    expect(got.must_fix).toEqual([]);
    expect(got.worth_a_look).toEqual([expect.objectContaining({ rule: "drafts", text: expect.stringContaining("1 finding is still a draft"), to: "engagement-findings" })]);
    expect(got.worth_a_look[0].text).toContain("1 medium");
    // Ruled out in the report itself: decided.
    expect(look({ findings, items: [item(), item({ id: "i2", check_id: "manual:2", outcome: "false_positive" })] })).toEqual([]);
  });

  describe("a high or critical result nobody has answered", () => {
    const draft = (over: Partial<CheckFinding> = {}) => finding({ id: "f2", check_id: "b", status: "draft", ...over });
    const left = (over: Partial<CheckItem> = {}) => item({ id: "i2", check_id: "b", included: false, outcome: "not_tested", ...over });
    const scanned = [{ host: "shop.example", check_id: "b", severity: "critical", title: "Old server" }];

    it("stops publishing, even when the report leaves it out", () => {
      expect(check({ findings: [finding(), draft()] }).must_fix).toEqual([expect.objectContaining({ rule: "unanswered", to: "engagement-findings", text: expect.stringContaining("1 high or critical result has no answer") })]);
      expect(must({ findings: [finding(), draft()], items: [item(), left()] })).toEqual(["unanswered"]);
      expect(must({ findings: [finding(), draft({ severity: "critical" })], items: [item(), left({ severity: "critical", included: true })] })).toEqual(["unanswered"]);
      expect(look({ findings: [finding(), draft()] })).toEqual([]);
    });

    it("stops publishing when it was never brought in, unless the list is too full to take it", () => {
      expect(check({ scanned }).must_fix).toEqual([expect.objectContaining({ rule: "unanswered", text: expect.stringContaining("Bring in scan findings") })]);
      expect(must({ items: [item(), left()] })).toEqual(["unanswered"]);
      const full = Array.from({ length: 400 }, (_, n) => finding({ id: `x${n}`, check_id: `x${n}`, status: "ruled_out" }));
      expect(must({ scanned, findings: [finding(), ...full] })).toEqual([]);
      expect(look({ scanned, findings: [finding(), ...full] })).toEqual(["unanswered"]);
    });

    it("is answered by confirming, withdrawing or ruling it out, or by what the report tells the customer", () => {
      for (const status of ["withdrawn", "ruled_out"] as const) expect(must({ scanned, findings: [finding(), draft({ status })] })).toEqual([]);
      for (const outcome of ["not_confirmed", "false_positive"]) expect(must({ scanned, findings: [finding(), draft()], items: [item(), left({ included: true, outcome })] })).toEqual([]);
      expect(must({ scanned: [{ ...scanned[0], severity: "medium" }] })).toEqual([]);
    });

    it("says when one is waiting for a second admin", () => {
      expect(check({ findings: [finding(), draft({ rule_out_by: "admin-1" })] }).must_fix[0].text).toContain("1 is waiting for a second admin");
    });

    it("can only be looked at once the findings can't change, and a stopped test may say it wasn't tested", () => {
      expect(must({ state: "closed", findings: [finding(), draft()] })).toEqual([]);
      expect(look({ state: "closed", findings: [finding(), draft()] })).toEqual(["unanswered"]);
      expect(must({ state: "aborted", findings: [finding(), draft()], items: [item(), left({ included: true })] })).toEqual([]);
      expect(must({ state: "aborted", findings: [finding(), draft()], items: [item(), left()] })).toEqual(["unanswered"]);
    });
  });

  it("won't call a finding confirmed once it has been ruled out", () => {
    expect(check({ findings: [finding({ status: "ruled_out" })] }).must_fix).toEqual([expect.objectContaining({ rule: "ruled_out", to: "outcome-i1" })]);
    expect(must({ findings: [finding({ status: "ruled_out" })], items: [item({ included: false })] })).toEqual([]);
  });

  it("queries what the report calls not tested, once", () => {
    const items = [item(), item({ id: "i2", check_id: "b", outcome: "not_tested" }), item({ id: "i3", check_id: "c", outcome: "not_tested" })];
    expect(check({ items, summary: input().summary.replace("1 issue", "3 issues") }).worth_a_look).toEqual([expect.objectContaining({ rule: "not_tested", to: "outcome-i2" })]);
  });

  it("stops an empty test log while it can still be filled in, and queries it after", () => {
    expect(check({ logEntries: 0 }).must_fix).toEqual([expect.objectContaining({ rule: "empty_log", to: "engagement-test-log" })]);
    for (const state of ["closed", "aborted"] as const) expect(must({ state, logEntries: 0 })).toEqual([]);
    expect(look({ state: "closed", logEntries: 0 })).toEqual(["empty_log"]);
  });

  it("queries a summary with no limits, one that hides a stop, and one nobody rewrote", () => {
    expect(look({ summary: "One finding needs fixing now." })).toEqual(["limits"]);
    expect(look({ summary: "Testing was limited to the shop.", state: "aborted" })).toEqual(["limits"]);
    expect(look({ summary: "Testing was stopped early.", state: "aborted" })).toEqual([]);
    expect(look({ summary: "Testing of the 1 system in scope found 1 issue: 1 high." })).toEqual(["starting_summary", "limits"]);
  });
});

describe("every must-fix can be put right", () => {
  // Otherwise a customer whose report went back to draft for a correction could never have it again.
  it("on a closed engagement: only the report's own text, its choices and the test areas can stop it", () => {
    const [first, ...rest] = input().coverage;
    const bad = check({
      state: "closed",
      summary: "The shop is fully secure. TODO",
      logEntries: 0,
      findings: [finding({ status: "withdrawn" }), finding({ id: "f2", check_id: "b", status: "draft" })],
      items: [item({ severity: "low", cvss_vector: CRITICAL, title: "[the system]", evidence: "", host: "x.example" })],
      coverage: [{ ...first, status: "not_applicable", note: "" }, ...rest],
    });
    expect(bad.must_fix.length).toBeGreaterThan(4);
    for (const p of bad.must_fix) expect(p.to, p.rule).toMatch(/^(report-summary-r1|(evidence|outcome|included)-i1|engagement-test-areas)$/);
  });
});

describe("changing a published report", () => {
  it("counts only what the change adds, so an old problem never blocks a correction", () => {
    const old = input({ items: [item({ business_impact: "", remediation: "" })], summary: "The shop is fully secure." });
    const better = { ...old, items: [item({ remediation: "" })] };
    expect(addedProblems(checkReport(old), checkReport(better))).toEqual([]);
    const worse = { ...better, summary: "The shop is fully secure and unhackable." };
    expect(addedProblems(checkReport(better), checkReport(worse))).toEqual([expect.objectContaining({ rule: "promise" })]);
    expect(addedProblems(checkReport(old), checkReport({ ...old, items: [item({ evidence: "", business_impact: "", remediation: "" })] }))).toHaveLength(1);
  });
});
