// A penetration test's dates as a calendar file (iCalendar, RFC 5545): when
// testing may run, the last day to ask for a retest, and agreed fix dates.
//
// Calendars are shared and synced to phones, so an event says no more than the
// test's reference and how many fixes are due: never a system or a finding.
// Each event keeps the same id, so bringing in a newer file updates it. Pure.
import type { EngagementState } from "./exploitability/types";

export type CalendarInput = {
  engagement: { id: string; reference: string; state: EngagementState; window_start: string | null; window_end: string | null };
  /** Times agreed inside the overall window. With none, the overall window is used. */
  windows: ReadonlyArray<{ id: string; starts_at: string; ends_at: string }>;
  /** The last moment a retest can be asked for, when one still can. */
  retestBy: string | null;
  /** YYYY-MM-DD for each finding still to fix by an agreed date. */
  fixDates: readonly string[];
  siteUrl: string;
};

const DAY_MS = 86_400_000;
const STILL_TO_TEST: readonly EngagementState[] = ["booked", "scoped", "authorised", "in_window"];

const moment = (iso: string) => `${new Date(iso).toISOString().slice(0, 19).replace(/[-:]/g, "")}Z`;
const dayOf = (iso: string) => iso.slice(0, 10).replace(/-/g, "");
const dayAfter = (iso: string) => dayOf(new Date(Date.parse(`${iso.slice(0, 10)}T00:00:00Z`) + DAY_MS).toISOString());
const text = (s: string) => s.replace(/[\r\n\t]+/g, " ").replace(/[\\;,]/g, (c) => `\\${c}`);

/** A line may hold 75 bytes. The rest goes on lines that start with a space. */
function fold(line: string): string {
  const parts: string[] = [];
  let part = "";
  let bytes = 0;
  for (const char of line) {
    const size = new TextEncoder().encode(char).length;
    if (bytes + size > 75) {
      parts.push(part);
      part = " ";
      bytes = 1;
    }
    part += char;
    bytes += size;
  }
  return [...parts, part].join("\r\n");
}

/** The file, or null when nothing is still to come. */
export function engagementCalendar(input: CalendarInput, now: Date): string | null {
  const { engagement: e, siteUrl } = input;
  const today = now.toISOString().slice(0, 10);
  const link = `${siteUrl}/dashboard/engagements/${e.id}`;
  const event = (id: string, when: string[], summary: string) => [
    "BEGIN:VEVENT",
    `UID:${e.id}-${id}@hebridescyber.co.uk`,
    `DTSTAMP:${moment(now.toISOString())}`,
    ...when,
    `SUMMARY:${text(`${summary} (${e.reference})`)}`,
    `DESCRIPTION:${text(`Sign in to see the details: ${link}`)}`,
    `URL:${link}`,
    // The date doesn't make anyone busy.
    "TRANSP:TRANSPARENT",
    "END:VEVENT",
  ];
  const timed = (from: string, to: string) => [`DTSTART:${moment(from)}`, `DTEND:${moment(to)}`];
  const allDay = (on: string) => [`DTSTART;VALUE=DATE:${dayOf(on)}`, `DTEND;VALUE=DATE:${dayAfter(on)}`];

  const events: string[][] = [];
  if (STILL_TO_TEST.includes(e.state)) {
    const whole = e.window_start && e.window_end ? [{ id: null, starts_at: e.window_start, ends_at: e.window_end }] : [];
    for (const w of input.windows.length ? input.windows : whole) {
      if (Date.parse(w.ends_at) > now.getTime()) events.push(event(w.id ? `window-${w.id}` : "window", timed(w.starts_at, w.ends_at), "Penetration test window"));
    }
  }
  const due = new Map<string, number>();
  for (const on of input.fixDates) if (on >= today) due.set(on, (due.get(on) ?? 0) + 1);
  for (const [on, count] of [...due].sort(([a], [b]) => a.localeCompare(b))) events.push(event(`fix-${dayOf(on)}`, allDay(on), `${count} penetration test fix${count === 1 ? "" : "es"} due`));
  if (input.retestBy && Date.parse(input.retestBy) >= now.getTime()) events.push(event("retest", allDay(input.retestBy), "Last day to ask for a retest"));

  if (events.length === 0) return null;
  return [["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Hebrides Cyber//Penetration tests//EN", "CALSCALE:GREGORIAN", "METHOD:PUBLISH"], ...events, ["END:VCALENDAR"]].flat().map(fold).join("\r\n") + "\r\n";
}
