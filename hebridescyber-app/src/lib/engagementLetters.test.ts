// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { describe, expect, it } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { buildLetter, checkLetter, letterProblem, letterStatements, letterUrl, lettersEnabled, newLetterCode, readLetterCode, renderLetterHtml, testedDates } from "./engagementLetters";
import { renderHtmlPdf } from "./htmlPdf";

const item = (severity: string, outcome: string, retest_status = "not_retested", retested_at: string | null = null) => ({ severity, outcome, retest_status, retested_at });
const details = (over: Partial<Parameters<typeof buildLetter>[0]> = {}) =>
  buildLetter({
    engagement: { reference: "ENG-1", customer_name: " Acme & Sons " },
    tested: { from: "2026-12-01T09:00:00Z", to: "2026-12-05T17:00:00Z" },
    systems: ["b.example", "a.example"],
    coverage: [{ area: "ATHN", status: "done" }, { area: "APIT", status: "not_applicable" }],
    items: [item("high", "confirmed", "fixed", "2026-12-20T00:00:00Z"), item("high", "confirmed"), item("low", "not_confirmed"), item("low", "false_positive")],
    showSystems: true,
    showFindings: true,
    ...over,
  });
const text = (d: ReturnType<typeof details>) => letterStatements(d).map((s) => `${s.label}: ${s.text}`).join("\n");

describe("the letter's facts", () => {
  it("counts confirmed findings and what has been fixed, and owns up to the unconfirmed", () => {
    const said = text(details());
    expect(said).toContain("Confirmed problems: 2 high (1 since shown to be fixed). 1 other possible problem was reported but not confirmed.");
    expect(said).toContain("Systems: a.example, b.example");
    expect(said).toContain("Last tested again: 20 December 2026");
    expect(said).toContain("Areas that didn't apply: APIs");
    expect(said).toContain("Dates: 1 December 2026 to 5 December 2026");
  });

  it("gives no date for a retest that couldn't look, and doesn't call partly fixed fixed", () => {
    const d = details({ items: [item("high", "confirmed", "partly_fixed", "2026-12-20T00:00:00Z"), item("high", "confirmed", "could_not_retest", "2026-12-28T00:00:00Z")] });
    expect(d).toMatchObject({ last_retest_at: "2026-12-20T00:00:00Z", findings: [{ severity: "high", found: 2, fixed: 0 }] });
  });

  it("says when something was left out, so silence can't pass for a clean result", () => {
    const d = details({ showSystems: false, showFindings: false });
    expect(d).toMatchObject({ systems: null, findings: null, unconfirmed: null, last_retest_at: null });
    const said = text(d);
    expect(said).toContain("2 systems. The customer chose not to name them here.");
    expect(said).toContain("doesn't say how many problems were found");
    expect(JSON.stringify(d)).not.toContain("a.example");
  });

  it("says none were found only when that was the result", () => {
    expect(text(details({ items: [] }))).toContain("Confirmed problems: None.");
  });

  it("prints, escaped, with its link and its limits", async () => {
    const html = renderLetterHtml({ code: "ABCDE-FGHJK-MNPQR-STVWX", details: details(), issued_at: "2026-12-21T00:00:00Z" });
    expect(html).toContain("Acme &amp; Sons");
    expect(html).toContain("https://www.hebridescyber.co.uk/verify/ABCDE-FGHJK-MNPQR-STVWX");
    expect(html).toContain("isn&#39;t a certificate");
    expect((await renderHtmlPdf(html)).subarray(0, 4).toString()).toBe("%PDF");
  });
});

describe("codes", () => {
  it("are unguessable, readable and read back however they are typed", () => {
    const code = newLetterCode();
    expect(code).toMatch(/^[0-9A-HJKMNP-TV-Z]{5}(-[0-9A-HJKMNP-TV-Z]{5}){3}$/);
    expect(newLetterCode()).not.toBe(code);
    expect(readLetterCode(` ${code.toLowerCase().replace(/-/g, " ")} `)).toBe(code);
    expect(readLetterCode("O1I2L-ABCDE-ABCDE-ABCDE")).toBe("01121-ABCDE-ABCDE-ABCDE");
    expect(readLetterCode("ABCDE")).toBeNull();
    expect(readLetterCode("%_%_%-ABCDE-ABCDE-ABCDE")).toBeNull();
  });
  it("make a www link", () => {
    expect(letterUrl("X", "https://www.example.test/")).toBe("https://www.example.test/verify/X");
  });
});

describe("letterProblem", () => {
  const e = { state: "reported" as const, customer_name: "Acme", window_start: "2026-12-01", window_end: "2026-12-05" };
  it("needs a finished test and a named customer", () => {
    expect(letterProblem(e)).toBeNull();
    expect(letterProblem({ ...e, state: "closed" })).toBeNull();
    expect(letterProblem({ ...e, state: "aborted" })).toMatch(/stopped/);
    expect(letterProblem({ ...e, state: "in_window" })).toMatch(/finished/);
    expect(letterProblem({ ...e, customer_name: " " })).toMatch(/name/);
  });
  it("stays off unless switched on exactly", () => {
    expect(lettersEnabled({})).toBe(false);
    expect(lettersEnabled({ EXPLOIT_LETTERS_ENABLED: "1" })).toBe(false);
    expect(lettersEnabled({ EXPLOIT_LETTERS_ENABLED: "true" })).toBe(true);
  });
});

describe("checkLetter", () => {
  const CODE = "ABCDE-FGHJK-MNPQR-STVWX";
  const row = (over: object = {}) => ({ id: "l1", engagement_id: "e1", owner: "o1", code: CODE, details: details(), issued_at: "2026-12-21T00:00:00Z", withdrawn_at: null, ...over });
  const check = (rows: object[], now = new Date("2026-12-23T00:00:00Z")) => checkLetter(fakeDb({ engagement_letters: rows as Record<string, unknown>[] }) as unknown as SupabaseClient, CODE.toLowerCase(), now);

  it("gives only the letter's own facts", async () => {
    const got = await check([row()]);
    expect(got).toMatchObject({ ok: true, data: { status: "issued", old: false, newerIssuedAt: null } });
    expect(JSON.stringify(got)).not.toMatch(/o1|e1|"l1"/);
  });
  it("gives nothing but the date for a withdrawn one, and nothing for an unknown one", async () => {
    expect(await check([row({ withdrawn_at: "2026-12-22T00:00:00Z" })])).toEqual({ ok: true, data: { status: "withdrawn", withdrawnAt: "2026-12-22T00:00:00Z" } });
    expect(await check([])).toEqual({ ok: true, data: { status: "unknown" } });
  });
  it("points to a newer letter for the same test, and says when the test is old", async () => {
    const newer = row({ id: "l2", code: "2BCDE-FGHJK-MNPQR-STVWX", issued_at: "2026-12-22T00:00:00Z" });
    expect(await check([row(), newer, row({ id: "l3", engagement_id: "e2", code: "3BCDE-FGHJK-MNPQR-STVWX", issued_at: "2027-01-01T00:00:00Z" })])).toMatchObject({ data: { newerIssuedAt: "2026-12-22T00:00:00Z" } });
    expect(await check([row()], new Date("2028-01-01T00:00:00Z"))).toMatchObject({ data: { old: true } });
  });
  it("fails loudly rather than calling a real letter unknown", async () => {
    const db = fakeDb();
    db.failing.engagement_letters = { message: "down" };
    expect(await checkLetter(db as unknown as SupabaseClient, CODE)).toMatchObject({ ok: false });
  });
});

describe("the dates on a letter", () => {
  const e = { window_start: "2026-12-01T00:00:00.000Z", window_end: "2026-12-31T00:00:00.000Z", testing_started_at: null, testing_finished_at: null };
  const now = new Date("2026-12-11T00:00:00.000Z");
  it("never run past the day testing finished, or today", () => {
    expect(testedDates({ ...e, testing_started_at: "2026-12-03T09:00:00.000Z", testing_finished_at: "2026-12-10T17:00:00.000Z" }, now)).toEqual({ from: "2026-12-03T09:00:00.000Z", to: "2026-12-10T17:00:00.000Z" });
    expect(testedDates(e, now)).toEqual({ from: e.window_start, to: now.toISOString() });
  });
  it("stay inside the agreed window", () => {
    expect(testedDates({ ...e, testing_started_at: "2026-11-30T00:00:00.000Z", testing_finished_at: "2027-01-05T00:00:00.000Z" }, new Date("2027-01-06"))).toEqual({ from: e.window_start, to: e.window_end });
  });
});
