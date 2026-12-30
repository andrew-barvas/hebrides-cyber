// "This flaw doesn't affect us", said of one flaw in one part of a software
// parts list (migration 186), and what that does to the counts. Pure and
// browser-safe: the page and the API count with the same code.
//
// A statement sets a flaw aside; it never says it is fixed. It covers one
// exact version, and stops holding after its review date, or if the flaw is
// found on CISA's exploited list and wasn't there when the statement was made.
import type { SoftwareListResult } from "./softwareLists";
import type { NotAffectedJustification } from "./threatWatch/vexJustifications";

export type FlawStatement = {
  id: string;
  list_id: string;
  ecosystem: string;
  part: string;
  version: string;
  flaw_id: string;
  justification: NotAffectedJustification;
  detail: string;
  /** YYYY-MM-DD: the last day it holds. */
  review_on: string;
  exploited_when_set: boolean;
  updated_at: string;
};

export const MAX_REVIEW_DAYS = 365;
export const MAX_STATEMENTS_PER_LIST = 500;

/** The five VEX reasons, worded for a part in a list. */
export const PART_JUSTIFICATION_LABELS: Record<NotAffectedJustification, string> = {
  component_not_present: "The part is listed, but isn't in what we run",
  vulnerable_code_not_present: "The vulnerable code isn't in our copy of the part",
  vulnerable_code_not_in_execute_path: "The vulnerable code is there, but never runs",
  vulnerable_code_cannot_be_controlled_by_adversary: "An attacker can't reach or control the vulnerable code",
  inline_mitigations_already_exist: "Protections already built in block it",
};

/** open: nobody has said otherwise. review_due and now_exploited were set aside and count again. */
export type FlawState = "open" | "set_aside" | "review_due" | "now_exploited";
export type PlacedFlaw = { state: FlawState; statement: FlawStatement | null };

type Part = { e: string; n: string; v: string };
const keyOf = (listId: string, p: Part, flawId: string) => JSON.stringify([listId, p.e, p.n, p.v, flawId]);

/** YYYY-MM-DD, `days` from now, in UTC. */
export const dayFrom = (now: Date, days = 0): string => new Date(now.getTime() + days * 86_400_000).toISOString().slice(0, 10);

export function statementState(s: Pick<FlawStatement, "review_on" | "exploited_when_set">, flaw: { exploited: boolean }, now: Date): Exclude<FlawState, "open"> {
  if (flaw.exploited && !s.exploited_when_set) return "now_exploited";
  return dayFrom(now) > s.review_on ? "review_due" : "set_aside";
}

/** Where each flaw of a list stands, and the counts without the ones set aside. */
export function placeFlaws(listId: string, result: SoftwareListResult, statements: readonly FlawStatement[], now: Date) {
  const said = new Map(statements.map((s) => [keyOf(s.list_id, { e: s.ecosystem, n: s.part, v: s.version }, s.flaw_id), s]));
  const place = (p: Part, flawId: string): PlacedFlaw => {
    const statement = said.get(keyOf(listId, p, flawId)) ?? null;
    return { statement, state: statement ? statementState(statement, result.flaws[flawId], now) : "open" };
  };
  // One flaw can be in two parts: it is only set aside when it is in every one.
  const counted = new Set<string>();
  let openParts = 0;
  for (const p of result.affected) {
    const open = p.flaws.filter((id) => place(p, id).state !== "set_aside");
    if (open.length > 0) openParts++;
    for (const id of open) counted.add(id);
  }
  return { place, openParts, counted, setAside: Object.keys(result.flaws).filter((id) => !counted.has(id)) };
}
