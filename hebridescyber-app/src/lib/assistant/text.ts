// Cleans what the assistant endpoint sends (docs/API.md, "AI assistants"). Titles, details
// and device names can hold words written by whoever controls a scanned site or
// a device, and the reader is a language model that might obey them. This
// removes what a person couldn't see, limits the length and hides secrets. It
// can't tell a hostile sentence from an honest one: tools.ts keeps this text in
// fields named quoted_*, and says what they are.
import { hideSecrets } from "../secretText";

const CUT = " [cut short]";
const EMAIL = /[^\s"'<>(),:;[\]]+@[^\s"'<>(),:;[\]]+\.[a-z]{2,}/gi;
/** Read past the limit, so a secret across the cut is still recognised whole. */
const LOOK_AHEAD = 4000;

/** Control characters except line ends, and everything invisible: direction marks, zero-width characters, tag characters, half pairs. */
const HIDDEN = /[^\P{C}\n\r\t]|[\u115f\u1160\u3164\uffa0\ufe00-\ufe0f\u{e0100}-\u{e01ef}]/gu;

function clean(value: unknown, max: number): string {
  if (typeof value !== "string") return "";
  return hideSecrets(value.slice(0, max + LOOK_AHEAD).replace(HIDDEN, "").replace(/\r\n?|[\u2028\u2029]/g, "\n"));
}

function cut(text: string, max: number): string {
  const characters = [...text];
  return characters.length > max ? characters.slice(0, max).join("").trimEnd() + CUT : text;
}

/** Text from a scan or a device, on one line. Null when there is none. */
export function quoted(value: unknown, max: number): string | null {
  const text = clean(value, max).replace(EMAIL, "[email hidden]").replace(/\s+/g, " ").trim();
  return text ? cut(text, max) : null;
}

/** Our own fix advice, with its lines kept. It can repeat names found on the site, so it is cleaned too. */
export function ownText(value: unknown, max: number): string | null {
  const text = clean(value, max).trim();
  return text ? cut(text, max) : null;
}

/** A hostname, or our name for a check without the part after ":" that a site can choose. Nothing else fits in either. */
export const siteName = (host: string): string => host.toLowerCase().replace(/[^a-z0-9.:_-]/g, "").slice(0, 253);
export const checkName = (checkId: string): string => checkId.split(":")[0].replace(/[^A-Za-z0-9._-]/g, "").slice(0, 100);
export const cveIds = (values: readonly unknown[] | null | undefined): string[] => (values ?? []).filter((v): v is string => typeof v === "string" && /^CVE-\d{4}-\d{4,}$/.test(v)).slice(0, 20);
