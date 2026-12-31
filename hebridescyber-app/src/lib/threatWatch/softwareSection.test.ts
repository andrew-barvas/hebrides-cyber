import { describe, expect, it } from "vitest";
import { DEFAULT_SECTIONS, parseSections, threatReportHtml, threatReportJson, type ThreatReportData } from "./reportBuilder";
import { gatherSoftwareSection, type SoftwareSection } from "./softwareSection";
import { memoryDb } from "./testDb";

const NOW = new Date("2026-12-29T12:00:00Z");
const flaw = (id: string, exploited = false) => ({ id, cves: [`CVE-${id}`], severity: "high", exploited, summary: "" });
const list = (over: Record<string, unknown> = {}) => ({
  id: "l1", owner: "o", name: "Till <b>", total_parts: 5, checked_at: "2026-12-28T10:00:00Z", check_failed_at: null,
  result: { checked: 3, affected: [{ e: "npm", n: "a", v: "1", flaws: ["1", "2"], fixed: "2" }], flaws: { "1": flaw("1", true), "2": flaw("2") }, exploitedKnown: true, withoutDetails: 0 },
  ...over,
});
const said = { id: "s", owner: "o", list_id: "l1", ecosystem: "npm", part: "a", version: "1", flaw_id: "2", justification: "component_not_present", detail: "Only in the test build", review_on: "2027-01-31", exploited_when_set: false };
const gather = (lists: unknown[], statements: unknown[] = [], role = "owner") => gatherSoftwareSection(memoryDb({ software_lists: lists as never, software_flaw_statements: statements as never }).client, "o", role, NOW);
const html = (software: SoftwareSection | null) => threatReportHtml({ generatedAt: NOW.toISOString(), view: null, sections: ["software"], rows: [], total: 0, truncated: false, people: {}, facts: {}, software } as ThreatReportData, { accountLabel: "Me" });

describe("the software parts lists section", () => {
  it("is only there when asked for", () => {
    expect(DEFAULT_SECTIONS).not.toContain("software");
    expect(parseSections("software")).toEqual(["software"]);
  });

  it("prints what counts and, apart from it, what was set aside and until when", async () => {
    const got = await gather([list()], [said]);
    expect(got).toMatchObject({ lists: [{ open: [{ part: "a 1 (npm)", flaws: [{ cve: "CVE-1", exploited: true }] }], setAside: [{ flaw: "CVE-2", reviewOn: "2027-01-31" }], parts: { total: 5, checked: 3, notChecked: 2 } }] });
    const page = html(got);
    expect(page).toContain("CVE-1 (high, being exploited)");
    expect(page).toContain("Only in the test build");
    expect(page).toContain("Not fixed, and counted again after the review date");
    expect(page).toContain("Till &lt;b&gt;");
    expect(threatReportJson({ sections: ["software"], rows: [], total: 0, software: got } as unknown as ThreatReportData)).toMatchObject({ software: got });
  });

  it("gives a read-only role none that is kept for a client, and says so", async () => {
    const lists = [list(), list({ id: "l2", name: "Bakery's till", client_id: "c1" })];
    for (const role of ["owner", "admin", "developer"]) expect((await gather(lists, [], role))!.lists).toHaveLength(2);
    for (const role of ["auditor", "member", "something-new"]) {
      const got = await gather(lists, [], role);
      expect(got!.lists.map((l) => l.name)).toEqual(["Till <b>"]);
      expect(html(got)).toContain("kept for one of the account's clients isn't shown");
      expect(html(got)).not.toContain("Bakery");
    }
  });

  it("never reads a failed check or a failed read as clean", async () => {
    const never = html(await gather([list({ result: null, checked_at: null, check_failed_at: "2026-12-29T10:00:00Z" })]));
    expect(never).toContain("doesn't mean the parts are safe");
    expect(html(await gather([list({ check_failed_at: "2026-12-29T10:00:00Z" })]))).toContain("This is the result from 2026-12-28");
    for (const table of ["software_lists", "software_flaw_statements"]) {
      const db = memoryDb({ software_lists: [list()] as never, software_flaw_statements: [] });
      db.fail({ table, op: "select", message: "down" });
      expect(await gatherSoftwareSection(db.client, "o", "owner", NOW)).toBeNull();
    }
    for (const page of [never, html(null)]) expect(page).not.toContain("No known flaws");
  });
});
