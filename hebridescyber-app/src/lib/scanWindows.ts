// Scan window enforcement — determines whether a scan is allowed to run
// right now based on the target's configured time-of-day window.
//
// Pure/sync so it's unit-testable without touching Supabase, same pattern
// as scanCadence.ts. The enqueue script passes the window columns in and
// this function just answers yes/no.

export type ScanWindow = {
  // "HH:MM", "HH:MM:SS" (how Postgres returns a time column), or null (no restriction)
  startTime: string | null;
  endTime: string | null;
  timezone: string;         // IANA timezone, e.g. "Europe/London"
};

function parseHHMM(hhmm: string): { hours: number; minutes: number } | null {
  const match = hhmm.match(/^(\d{1,2}):(\d{2})(?::\d{2}(?:\.\d+)?)?$/);
  if (!match) return null;
  const hours = parseInt(match[1], 10);
  const minutes = parseInt(match[2], 10);
  if (hours < 0 || hours > 23 || minutes < 0 || minutes > 59) return null;
  return { hours, minutes };
}

function toMinuteOfDay(hours: number, minutes: number): number {
  return hours * 60 + minutes;
}

/**
 * True when `now` falls within the target's scan window (or when no window is set).
 *
 * Supports overnight windows (e.g. 22:00–06:00) where start > end.
 */
export function isWithinScanWindow(window: ScanWindow, now: Date): boolean {
  if (!window.startTime || !window.endTime) return true;

  const start = parseHHMM(window.startTime);
  const end = parseHHMM(window.endTime);
  if (!start || !end) return true;

  let localTimeStr: string;
  try {
    localTimeStr = now.toLocaleTimeString("en-GB", {
      timeZone: window.timezone,
      hour12: false,
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return true;
  }

  const localParsed = parseHHMM(localTimeStr);
  if (!localParsed) return true;

  const nowMins = toMinuteOfDay(localParsed.hours, localParsed.minutes);
  const startMins = toMinuteOfDay(start.hours, start.minutes);
  const endMins = toMinuteOfDay(end.hours, end.minutes);

  if (startMins <= endMins) {
    return nowMins >= startMins && nowMins < endMins;
  }
  // Overnight window (e.g. 22:00–06:00)
  return nowMins >= startMins || nowMins < endMins;
}

/**
 * The shortest window a customer may set. GitHub starts our scheduled runs
 * late and only a few times a day (docs/WORKFLOWS.md), so a shorter one would
 * often pass with nothing looking at it, and the site would go unscanned.
 */
export const MIN_WINDOW_MINUTES = 240;

/** How long the window is open each day, or null when none (or a broken one) is set. */
export function windowMinutes(window: ScanWindow): number | null {
  const start = window.startTime ? parseHHMM(window.startTime) : null;
  const end = window.endTime ? parseHHMM(window.endTime) : null;
  if (!start || !end) return null;
  return (toMinuteOfDay(end.hours, end.minutes) - toMinuteOfDay(start.hours, start.minutes) + 1440) % 1440;
}

/**
 * How much sooner than the plan's interval a site with a window counts as due.
 * Without it the start creeps later each day until it falls out of the window
 * and a day is missed. Six hours at most, so one window can't hold two scans.
 */
export function windowSlackMs(window: ScanWindow): number {
  return Math.min(windowMinutes(window) ?? 0, 360) * 60_000;
}

/** Why a window can't be saved, in words for the customer, or null when it can. */
export function scanWindowProblem(window: ScanWindow): string | null {
  if (!window.startTime && !window.endTime) return null;
  if (!window.startTime || !window.endTime) return "Set both a start and an end time, or neither.";
  const minutes = windowMinutes(window);
  if (minutes === null) return "That isn't a valid time.";
  if (minutes < MIN_WINDOW_MINUTES) return `The window must be at least ${MIN_WINDOW_MINUTES / 60} hours long. In a shorter one your scan could be missed.`;
  try {
    new Intl.DateTimeFormat("en-GB", { timeZone: window.timezone });
  } catch {
    return "We don't know that time zone.";
  }
  return null;
}
