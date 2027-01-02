// @vitest-environment node
import { describe, expect, it } from "vitest";
import { engagementCalendar, type CalendarInput } from "./engagementCalendar";

const now = new Date("2027-01-10T12:00:00Z");
const base: CalendarInput = {
  engagement: { id: "e1", reference: "ENG-1", state: "authorised", window_start: "2027-01-11T09:00:00Z", window_end: "2027-01-15T17:00:00Z" },
  windows: [],
  retestBy: null,
  fixDates: [],
  siteUrl: "https://www.hebridescyber.co.uk",
};
const ics = (over: Partial<CalendarInput> = {}) => engagementCalendar({ ...base, ...over }, now);
/** Lines as a calendar app reads them: folded ones joined again. */
const lines = (text: string | null) => (text ?? "").replace(/\r\n /g, "").split("\r\n");
const events = (text: string | null) => lines(text).filter((l) => l.startsWith("SUMMARY:")).map((l) => l.slice(8));

describe("the calendar file of a test's dates", () => {
  it("has the whole window when no times were agreed inside it", () => {
    const text = ics();
    expect(lines(text)).toEqual(expect.arrayContaining(["BEGIN:VCALENDAR", "VERSION:2.0", "UID:e1-window@hebridescyber.co.uk", "DTSTAMP:20270110T120000Z", "DTSTART:20270111T090000Z", "DTEND:20270115T170000Z", "SUMMARY:Penetration test window (ENG-1)", "END:VCALENDAR"]));
    expect(text!.endsWith("\r\n")).toBe(true);
  });

  it("has each agreed time instead when there are some, without the ones that have passed", () => {
    const windows = [
      { id: "w0", starts_at: "2027-01-09T09:00:00Z", ends_at: "2027-01-09T17:00:00Z" },
      { id: "w1", starts_at: "2027-01-11T09:00:00Z", ends_at: "2027-01-11T17:00:00Z" },
      { id: "w2", starts_at: "2027-01-12T09:00:00Z", ends_at: "2027-01-12T17:00:00Z" },
    ];
    const text = ics({ windows });
    expect(events(text)).toEqual(["Penetration test window (ENG-1)", "Penetration test window (ENG-1)"]);
    expect(lines(text).filter((l) => l.startsWith("UID:"))).toEqual(["UID:e1-window-w1@hebridescyber.co.uk", "UID:e1-window-w2@hebridescyber.co.uk"]);
  });

  it("leaves testing out once no more testing is planned", () => {
    for (const state of ["aborted", "reported", "closed"] as const) expect(ics({ engagement: { ...base.engagement, state } })).toBeNull();
  });

  it("has the last day to ask for a retest, and fix dates as counts, never what they're about", () => {
    const text = ics({ engagement: { ...base.engagement, state: "reported" }, retestBy: "2027-02-09T10:00:00.000Z", fixDates: ["2027-01-20", "2027-01-20", "2027-01-31", "2027-01-01"] });
    expect(events(text)).toEqual(["2 penetration test fixes due (ENG-1)", "1 penetration test fix due (ENG-1)", "Last day to ask for a retest (ENG-1)"]);
    // All-day events end the day after, which is how the format says "one day".
    expect(lines(text)).toEqual(expect.arrayContaining(["DTSTART;VALUE=DATE:20270120", "DTEND;VALUE=DATE:20270121", "DTSTART;VALUE=DATE:20270131", "DTEND;VALUE=DATE:20270201", "DTSTART;VALUE=DATE:20270209"]));
    expect(text).toContain("https://www.hebridescyber.co.uk/dashboard/engagements/e1");
  });

  it("keeps the same id for a date, so bringing the file in again updates it", () => {
    const one = ics({ fixDates: ["2027-01-20"] });
    expect(lines(one)).toContain("UID:e1-fix-20270120@hebridescyber.co.uk");
  });

  it("escapes what the format treats as punctuation, and folds long lines by bytes", () => {
    const text = ics({ engagement: { ...base.engagement, reference: `A, B; C\\D\nBEGIN:VEVENT ${"é".repeat(60)}` } })!;
    expect(events(text)[0]).toContain("(A\\, B\\; C\\\\D BEGIN:VEVENT é");
    expect(text.match(/^BEGIN:VEVENT/gm)).toHaveLength(1);
    for (const line of text.split("\r\n")) expect(Buffer.byteLength(line)).toBeLessThanOrEqual(75);
  });
});
