// What a customer agrees to when they authorise testing of one system: the
// window, the testing times, the systems left out and any speed limit, in wording we build and they
// read before they tick the box. The terms are stored with the authorisation
// (migration 176), so an engagement whose terms have since widened needs it
// signed again, and one that only narrowed doesn't. Server only, and pure.
import { createHash } from "node:crypto";
import { isPerSecond, speedText } from "./speedLimit";

type Slot = { startsAt: string; endsAt: string };
export type ConsentTerms = {
  windowStart: string;
  windowEnd: string;
  /** When testing may run inside the window. Empty: at any time in it. */
  testingTimes: Slot[];
  excludedHosts: string[];
  /** The speed limit. Left out when there is none, so terms agreed before there could be one read the same. */
  maxPerSecond?: number;
};

/** The terms as they stand, or null while there is no usable window to agree to. */
export function consentTerms(
  engagement: { window_start: string | null; window_end: string | null; max_requests_per_second?: number | null },
  testingTimes: readonly { starts_at: string; ends_at: string }[],
  excludedHosts: readonly string[],
): ConsentTerms | null {
  return readTerms({
    windowStart: engagement.window_start,
    windowEnd: engagement.window_end,
    testingTimes: testingTimes.map((t) => ({ startsAt: t.starts_at, endsAt: t.ends_at })),
    excludedHosts: [...excludedHosts],
    ...(engagement.max_requests_per_second == null ? {} : { maxPerSecond: engagement.max_requests_per_second }),
  });
}

/** Terms in one form, whatever order and time format they came in. Null when any part is missing or unreadable. */
function readTerms(value: unknown): ConsentTerms | null {
  if (!value || typeof value !== "object") return null;
  const { windowStart, windowEnd, testingTimes, excludedHosts, maxPerSecond } = value as Record<string, unknown>;
  if (!Array.isArray(testingTimes) || !Array.isArray(excludedHosts) || !excludedHosts.every((h) => typeof h === "string")) return null;
  if (maxPerSecond !== undefined && !isPerSecond(maxPerSecond)) return null;
  const window = readSlot({ startsAt: windowStart, endsAt: windowEnd });
  const slots = testingTimes.map(readSlot);
  if (!window || slots.some((s) => s === null)) return null;
  return {
    windowStart: window.startsAt,
    windowEnd: window.endsAt,
    testingTimes: (slots as Slot[]).sort((a, b) => (a.startsAt + a.endsAt).localeCompare(b.startsAt + b.endsAt)),
    excludedHosts: [...new Set(excludedHosts as string[])].sort(),
    ...(maxPerSecond === undefined ? {} : { maxPerSecond }),
  };
}

function readSlot(value: unknown): Slot | null {
  const { startsAt, endsAt } = (value ?? {}) as Record<string, unknown>;
  const start = typeof startsAt === "string" ? Date.parse(startsAt) : NaN;
  const end = typeof endsAt === "string" ? Date.parse(endsAt) : NaN;
  return end > start ? { startsAt: new Date(start).toISOString(), endsAt: new Date(end).toISOString() } : null;
}

/** The most the authorisation route takes. */
export const MAX_WORDING = 2000;

const time = (iso: string) => iso.slice(0, 16).replace("T", " ");

/**
 * The permission itself, stored word for word. When there are too many times or
 * systems to list, it counts the ones the page lists. The reference at the end
 * changes with any change to the terms, so an old wording never passes for a new one.
 */
export function consentWording(host: string, reference: string, terms: ConsentTerms): string {
  const times = terms.testingTimes.map((t) => `${time(t.startsAt)} to ${time(t.endsAt)}`).join("; ");
  const build = (listed: boolean) =>
    [
      `I own ${host}, or its owner has authorised me to commission this test.`,
      `I give Hebrides Cyber permission to send real test traffic to it under engagement ${reference}, from ${time(terms.windowStart)} to ${time(terms.windowEnd)} UTC,`,
      terms.testingTimes.length === 0 ? "at any time in that window." : listed ? `only at these times (UTC): ${times}.` : `only at the ${terms.testingTimes.length} testing times listed on this page.`,
      ...(terms.excludedHosts.length === 0 ? [] : [listed ? `These systems must not be tested: ${terms.excludedHosts.join(", ")}.` : `The ${terms.excludedHosts.length} systems listed as out of scope on this page must not be tested.`]),
      ...(terms.maxPerSecond === undefined ? [] : [`Test traffic must be sent at ${speedText(terms.maxPerSecond)}.`]),
      "I can withdraw this and stop the testing at any time.",
      `Terms reference: ${createHash("sha256").update(JSON.stringify([host, reference, terms])).digest("hex").slice(0, 12)}.`,
    ].join(" ");
  const full = build(true);
  return full.length <= MAX_WORDING ? full : build(false);
}

/**
 * True when `agreed`, as stored, allows everything `current` does: the window and
 * testing times now are inside the ones agreed, every system that was left out
 * still is, and it is no faster than any agreed speed limit. Unknown or unreadable terms cover nothing.
 */
export function consentCovers(agreed: unknown, current: ConsentTerms | null): boolean {
  const was = readTerms(agreed);
  if (!was || !current) return false;
  const allowed = merged(testingTimesOf(was));
  return (
    Date.parse(current.windowStart) >= Date.parse(was.windowStart) &&
    Date.parse(current.windowEnd) <= Date.parse(was.windowEnd) &&
    testingTimesOf(current).every((t) => allowed.some((a) => a.startsAt <= t.startsAt && t.endsAt <= a.endsAt)) &&
    was.excludedHosts.every((h) => current.excludedHosts.includes(h)) &&
    (was.maxPerSecond === undefined || (current.maxPerSecond !== undefined && current.maxPerSecond <= was.maxPerSecond))
  );
}

const testingTimesOf = (t: ConsentTerms): Slot[] => (t.testingTimes.length > 0 ? t.testingTimes : [{ startsAt: t.windowStart, endsAt: t.windowEnd }]);

/** Times that meet or overlap, joined. In order already, and all in one format, so they compare as text. */
function merged(slots: readonly Slot[]): Slot[] {
  const out: Slot[] = [];
  for (const s of slots) {
    const last = out.at(-1);
    if (last && s.startsAt <= last.endsAt) last.endsAt = s.endsAt > last.endsAt ? s.endsAt : last.endsAt;
    else out.push({ ...s });
  }
  return out;
}
