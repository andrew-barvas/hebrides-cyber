import { describe, expect, it } from "vitest";
import { clientListRows, softwareByClient } from "./softwareListClients";
import { memoryDb } from "./threatWatch/testDb";

const NOW = new Date("2026-12-31T12:00:00Z");
const skipped = { unidentified: 0, noVersion: 0, unsupported: 0, overLimit: 0 };
const flaw = (id: string, exploited = false) => ({ id, cves: [`CVE-${id}`], severity: "high", exploited, summary: "" });
const result = { checked: 3, affected: [{ e: "npm", n: "a", v: "1", flaws: ["1", "2"], fixed: "2" }, { e: "npm", n: "b", v: "1", flaws: ["2"], fixed: null }], flaws: { "1": flaw("1", true), "2": flaw("2") }, exploitedKnown: true, withoutDetails: 0 };
const list = (id: string, client_id: string | null, over: Record<string, unknown> = {}) => ({ id, owner: "o", client_id, name: `List ${id}`, format: "spdx", total_parts: 5, skipped, result, checked_at: "2026-12-30T10:00:00Z", check_failed_at: null, ...over });
const said = (list_id: string, part: string) => ({ id: `s-${list_id}-${part}`, owner: "o", list_id, ecosystem: "npm", part, version: "1", flaw_id: "2", justification: "component_not_present", detail: "Only in the test build", review_on: "2027-01-31", exploited_when_set: false, updated_at: "" });
const never = { result: null, checked_at: null, check_failed_at: "2026-12-31T10:00:00Z" };
const db = () => memoryDb({
  software_lists: [list("till", "bakery"), list("oven", "bakery", never), list("lift", "garage", { result: { ...result, affected: [], flaws: {} } }), list("ours", null), list("theirs", "bakery", { owner: "o2" })],
  software_flaw_statements: [said("till", "b")],
});

describe("softwareByClient", () => {
  it("counts each client's parts with known flaws, leaving out what was set aside", async () => {
    expect(await softwareByClient(db().client, "o", NOW)).toEqual(new Map([
      ["bakery", { lists: 2, openParts: 1, exploited: 1, notChecked: 1 }],
      ["garage", { lists: 1, openParts: 0, exploited: 0, notChecked: 0 }],
    ]));
  });

  it.each(["software_lists", "software_flaw_statements"])("is nothing, not none, when %s can't be read", async (table) => {
    const d = db();
    d.fail({ table, op: "select", message: "down" });
    expect(await softwareByClient(d.client, "o", NOW)).toBeNull();
  });
});

describe("clientListRows", () => {
  it("lists every flaw of that client's lists, and says so where there are none or no check", async () => {
    const d = db();
    const got = await clientListRows(d.client, "o", "bakery", NOW);
    expect(got).toEqual({ ok: true, rows: [
      ["List oven", "", "", "", "", "", "", "Not checked: this doesn't mean the parts are safe", "", "", "", "5"],
      ["List till", "a", "1", "npm", "CVE-1", "high", "Yes", "Known flaw", "", "2", "2026-12-30", "2"],
      ["List till", "a", "1", "npm", "CVE-2", "high", "No", "Known flaw", "", "2", "2026-12-30", "2"],
      ["List till", "b", "1", "npm", "CVE-2", "high", "No", "Set aside until 2027-01-31, not fixed", "The part is listed, but isn't in what we run: Only in the test build", "", "2026-12-30", "2"],
    ] });
    expect(await clientListRows(d.client, "o", "garage", NOW)).toEqual({ ok: true, rows: [["List lift", "", "", "", "", "", "", "No known flaws in the parts checked", "", "", "2026-12-30", "2"]] });
  });

  it("never calls a flaw not exploited when CISA's list couldn't be read, or hides a failed latest check", async () => {
    const d = memoryDb({ software_lists: [list("till", "bakery", { result: { ...result, exploitedKnown: false }, check_failed_at: "2026-12-31T10:00:00Z" })], software_flaw_statements: [] });
    const got = await clientListRows(d.client, "o", "bakery", NOW);
    if (!got.ok) throw new Error("failed");
    expect(got.rows.map((r) => r[6])).toEqual(["Not known", "Not known", "Not known"]);
    expect(got.rows[0][10]).toBe("2026-12-30 (a later check failed)");
  });

  it("fails rather than giving a short file", async () => {
    const d = db();
    d.fail({ table: "software_flaw_statements", op: "select", message: "down" });
    expect(await clientListRows(d.client, "o", "bakery", NOW)).toMatchObject({ ok: false });
  });
});
