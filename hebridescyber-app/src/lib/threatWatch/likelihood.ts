// How a flaw's likelihood of being attacked (FIRST's EPSS score) has moved
// (migration 139). One row a CVE, holding the days its score changed by a whole
// percentage point or more, newest last and never more than MAX_POINTS, so the
// table can't grow with time.
//
// It is extra detail beside the score itself: a page that can't read it says
// nothing about movement, and never that the score stood still.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "../dbErrors";
import { chunk } from "../pagedRead";
import type { Movement } from "./likelihoodText";

/** [YYYY-MM-DD, score from 0 to 1] */
export type Point = [string, number];

export const MAX_POINTS = 60;
const STEP = 0.01;
const COMPARE_DAYS = 30;
const DAY_MS = 86_400_000;
const isoDay = (d: Date) => d.toISOString().slice(0, 10);
/** Rounded: 0.03 - 0.02 is a hair under 0.01 in floating point. */
const gap = (a: number, b: number) => Math.round(Math.abs(a - b) * 1e5) / 1e5;

/** The list with this score added, or null when it hasn't moved enough to keep. */
export function addPoint(points: readonly Point[], score: number, day: string): Point[] | null {
  const last = points.at(-1);
  if (last && gap(last[1], score) < STEP) return null;
  return [...points.filter((p) => p[0] !== day), [day, score] satisfies Point].slice(-MAX_POINTS);
}

/** Against the score 30 days ago, or the first we recorded if that is later. Null when it hasn't moved, or we can't tell. */
export function movement(points: readonly Point[], score: number | null, now: Date): Movement | null {
  if (score === null || points.length === 0) return null;
  const cutoff = isoDay(new Date(now.getTime() - COMPARE_DAYS * DAY_MS));
  const then = points.filter((p) => p[0] <= cutoff).at(-1);
  const from = then ? then[1] : points[0][1];
  return gap(from, score) < STEP ? null : { from, since: then ? cutoff : points[0][0] };
}

function readPoints(value: unknown): Point[] {
  return Array.isArray(value) ? value.filter((p): p is Point => Array.isArray(p) && typeof p[0] === "string" && typeof p[1] === "number") : [];
}

/** Just the scores, for these CVEs. One FIRST hasn't scored is left out. */
export function scoresOf(cveIds: Iterable<string>, index: ReadonlyMap<string, { epss: number }>): Map<string, number> {
  const out = new Map<string, number>();
  for (const cve of cveIds) {
    const score = index.get(cve)?.epss;
    if (score !== undefined) out.set(cve, score);
  }
  return out;
}

type Read = { ok: true; byCve: Map<string, Point[]> } | { ok: false; error: { message: string; code?: string } };
async function readHistory(supabase: SupabaseClient, cveIds: readonly string[]): Promise<Read> {
  const byCve = new Map<string, Point[]>();
  for (const ids of chunk(cveIds)) {
    const { data, error } = await supabase.from("cve_likelihood").select("cve_id, points").in("cve_id", ids);
    if (error) return { ok: false, error };
    for (const r of (data ?? []) as Array<{ cve_id: string; points: unknown }>) byCve.set(r.cve_id, readPoints(r.points));
  }
  return { ok: true, byCve };
}

/** Keeps today's scores where they have moved. An error message, or null. */
export async function recordLikelihood(supabase: SupabaseClient, scores: ReadonlyMap<string, number>, now: Date): Promise<string | null> {
  if (scores.size === 0) return null;
  const read = await readHistory(supabase, [...scores.keys()]);
  // Never written over what couldn't be read.
  if (!read.ok) return isMissingSchemaError(read.error) ? null : `Couldn't read the likelihood history: ${read.error.message}`;
  const changed = [...scores].flatMap(([cve_id, score]) => {
    const points = addPoint(read.byCve.get(cve_id) ?? [], score, isoDay(now));
    return points ? [{ cve_id, points, updated_at: now.toISOString() }] : [];
  });
  for (const part of chunk(changed, 500)) {
    const { error } = await supabase.from("cve_likelihood").upsert(part, { onConflict: "cve_id" });
    if (error) return `Couldn't save the likelihood history: ${error.message}`;
  }
  return null;
}

/** How each of these has moved. One we can't tell about is left out. */
export async function readMovements(supabase: SupabaseClient, scores: ReadonlyMap<string, number | null>, now: Date = new Date()): Promise<Map<string, Movement>> {
  const out = new Map<string, Movement>();
  const known = [...scores].filter(([, s]) => s !== null).map(([cve]) => cve);
  const read = await readHistory(supabase, known);
  if (!read.ok) {
    if (!isMissingSchemaError(read.error)) console.error("[likelihood] history could not be read:", read.error.message);
    return out;
  }
  for (const [cve, points] of read.byCve) {
    const m = movement(points, scores.get(cve) ?? null, now);
    if (m) out.set(cve, m);
  }
  return out;
}
