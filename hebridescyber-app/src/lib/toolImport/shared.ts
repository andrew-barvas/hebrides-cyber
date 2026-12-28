// What the file readers share. A results file is somebody else's text: every
// value is checked before use, long text is shortened before it is searched, and
// raw requests, responses and commands are taken out of it.
import type { FindingSeverity } from "../findingsView";
import type { ToolEntry } from "./read";

/** The most results read from one file. */
export const MAX_RESULTS = 50_000;
/** Longer than anything saved, so shortening here never shows. */
const MAX_TEXT = 12_000;

/** A problem worth explaining to the person who chose the file. */
export class FileProblem extends Error {}

export type Read = { entries: (ToolEntry | null)[]; markedWrong?: number; notes?: string[] };
export type Node = Record<string, unknown>;

export const isNode = (v: unknown): v is Node => typeof v === "object" && v !== null && !Array.isArray(v);
export const listOf = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
/** A property the file itself set, never one every object has. */
export const own = (v: unknown, key: string): unknown => (isNode(v) && Object.hasOwn(v, key) ? v[key] : undefined);
export const dig = (v: unknown, ...path: string[]): unknown => path.reduce<unknown>(own, v);
export const text = (v: unknown): string => (typeof v === "string" ? v.slice(0, MAX_TEXT).trim() : typeof v === "number" ? String(v) : "");

export function checkCount(n: number): void {
  if (n > MAX_RESULTS) throw new FileProblem("That file holds more than 50,000 results. Export fewer systems at a time.");
}

/** A title on one line, however the tool wrapped it. */
export const oneLine = (raw: string): string => raw.replace(/\s+/g, " ").trim();

const REQUEST_LINE = /\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s\S{1,300}\sHTTP\/\d/;
const STATUS_LINE = /^[ \t]{0,20}HTTP\/\d(?:\.\d)?\s\d{3}\b/m;
const COMMAND = /^[ \t]{0,20}(?:[$#>][ \t]{0,3})?(?:(?:curl|wget)[ \t]{1,5}(?:-|['"]?https?:)|(?:python3?|bash|sh|powershell|perl|ruby|php)[ \t]{1,5}-(?:c|e|enc|r)\b)/i;

/** Ordinary text with raw requests and responses, commands and blocks of code taken out. */
export function wordsOnly(raw: string): string {
  let kept = raw.slice(0, MAX_TEXT).replace(/\r\n?/g, "\n");
  const starts = [kept.search(REQUEST_LINE), kept.search(STATUS_LINE)].filter((n) => n !== -1);
  const cut = starts.length > 0;
  if (cut) kept = kept.slice(0, Math.min(...starts));
  let inCode = false;
  const lines = kept.split("\n").map((l) => l.replace(/[ \t]+/g, " ").trim()).filter((line, i, all) => {
    if (/^[ \t]{0,20}(?:```|~~~)/.test(line)) {
      inCode = !inCode;
      return false;
    }
    return !inCode && !COMMAND.test(line) && (line === "" || line !== all[i - 1]);
  });
  return [lines.join("\n").trim(), cut ? "[request or response left out]" : ""].filter(Boolean).join("\n");
}

const BARE_HOST = /^(?:\[[0-9a-f:.]{2,45}\]|[a-z0-9._-]{1,253})(?::\d{1,5})?(?:[/?#]|$)/i;

/** The system in a web address, or in a bare name with or without a port. Empty when there isn't one. */
export function hostIn(raw: string): string {
  const value = raw.trim().slice(0, 2000);
  if (!value.includes("://") && !BARE_HOST.test(value)) return "";
  try {
    return new URL(value.includes("://") ? value : `https://${value}`).hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return "";
  }
}

/** A web address without what was sent to it: values, and any part of the path that isn't plain. */
export function webPlace(raw: string): string {
  const value = raw.trim().slice(0, 2000);
  const [address] = value.split(/[?#]/, 1);
  const scheme = /^[a-z][a-z0-9+.-]{0,30}:\/\//i.exec(address)?.[0] ?? "";
  const rest = address.slice(scheme.length).replace(/^[^/@]*@/, "");
  const plain = /^(?:(?!\.\.)[\w.~/:[\]@+-])*/.exec(rest)?.[0] ?? "";
  const query = value.slice(address.length).split("#", 1)[0];
  const names = [...new Set(new URLSearchParams(query).keys())].filter((n) => /^[\w.[\]-]{1,40}$/.test(n)).slice(0, 5);
  return `${scheme}${plain}${plain.length < rest.length ? "…" : ""}${names.length ? ` (parameters: ${names.join(", ")})` : ""}`;
}

/** FNV-1a: only there to keep two long or oddly written names apart. */
function shortHash(s: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) h = Math.imul(h ^ s.charCodeAt(i), 0x01000193);
  return (h >>> 0).toString(16).padStart(8, "0");
}

/** An id that fits the server's rule. One that has to be changed to fit gets a mark made from the original. */
export function stableKey(raw: string): string {
  if (/^[A-Za-z0-9._-]{1,80}$/.test(raw)) return raw;
  return `${raw.slice(0, 200).replace(/[^A-Za-z0-9._-]+/g, "-").slice(0, 71)}-${shortHash(raw)}`;
}

/** The levels a CVSS score falls into. Null for a score that isn't one. */
export function severityOfScore(score: number): FindingSeverity | null {
  if (!(score >= 0 && score <= 10)) return null;
  if (score === 0) return "info";
  if (score < 4) return "low";
  if (score < 7) return "medium";
  return score < 9 ? "high" : "critical";
}
export const scoreIn = (raw: string): number => (/^-?\d{1,3}(?:\.\d{1,6})?$/.test(raw) ? Number(raw) : NaN);
