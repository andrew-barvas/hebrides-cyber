// CVSS 3.1 and 4.0 base scores, worked out from the vector an analyst enters for
// a finding (3.1: first.org/cvss/v3.1/specification-document, section 7.1). Pure,
// and only the base metrics: a vector with temporal, threat or environmental ones
// is refused rather than scored as if they weren't there.

const WEIGHTS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  C: { H: 0.56, L: 0.22, N: 0 },
  I: { H: 0.56, L: 0.22, N: 0 },
  A: { H: 0.56, L: 0.22, N: 0 },
} as const;
const PR = { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } } as const;
const METRICS = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"] as const;

export type CvssRating = "none" | "low" | "medium" | "high" | "critical";
export type CvssScore = { vector: string; score: number; rating: CvssRating };

/** The specification's own round-up, on integers so 8.6 never becomes 8.7 from a floating-point tail. */
function roundUp(n: number): number {
  const i = Math.round(n * 100_000);
  return i % 10_000 === 0 ? i / 100_000 : (Math.floor(i / 10_000) + 1) / 10;
}

function ratingOf(score: number): CvssRating {
  if (score === 0) return "none";
  if (score < 4) return "low";
  if (score < 7) return "medium";
  return score < 9 ? "high" : "critical";
}

export type NvdCvssMetric = { type?: string; cvssData?: { baseScore?: number; vectorString?: string } };
export type NvdCvssMetrics = { cvssMetricV31?: NvdCvssMetric[]; cvssMetricV30?: NvdCvssMetric[]; cvssMetricV40?: NvdCvssMetric[]; cvssMetricV2?: NvdCvssMetric[] };
export type NvdCvss = { score: number; vector: string | null; version: "3.1" | "3.0" | "4.0" | "2.0" };

/**
 * The score to use from an NVD record: CVSS 3.1, 3.0, 4.0, then 2.0, and NVD's
 * own ("Primary") before another's. 3.x comes first so that scores stay
 * comparable with each other, but many newer flaws are scored in 4.0 alone, and
 * a reader that skips it treats a critical flaw as having no score. Every
 * reader of NVD's scores uses this one.
 */
export function bestNvdCvss(metrics: NvdCvssMetrics | undefined): NvdCvss | null {
  const lists = [
    [metrics?.cvssMetricV31, "3.1"],
    [metrics?.cvssMetricV30, "3.0"],
    [metrics?.cvssMetricV40, "4.0"],
    [metrics?.cvssMetricV2, "2.0"],
  ] as const;
  for (const [list, version] of lists) {
    if (!list || list.length === 0) continue;
    const pick = list.find((m) => m.type === "Primary") ?? list[0];
    const score = pick.cvssData?.baseScore;
    if (typeof score === "number" && Number.isFinite(score)) return { score, vector: pick.cvssData?.vectorString ?? null, version };
  }
  return null;
}

/** The base score for a CVSS 3.1 vector, or null when it isn't a complete, valid one. */
export function scoreCvss31(input: string): CvssScore | null {
  const parts = input.trim().toUpperCase().split("/");
  if (parts.shift() !== "CVSS:3.1" || parts.length !== METRICS.length) return null;
  const v: Record<string, string> = {};
  for (const part of parts) {
    const [metric, value, extra] = part.split(":");
    if (!value || extra !== undefined || metric in v) return null;
    v[metric] = value;
  }
  if (!METRICS.every((m) => m in v) || (v.S !== "U" && v.S !== "C")) return null;
  const weight = (metric: keyof typeof WEIGHTS) => (WEIGHTS[metric] as Record<string, number>)[v[metric]];
  const pr = (PR[v.S] as Record<string, number>)[v.PR];
  const w = { av: weight("AV"), ac: weight("AC"), ui: weight("UI"), c: weight("C"), i: weight("I"), a: weight("A"), pr };
  if (Object.values(w).some((n) => n === undefined)) return null;

  const iss = 1 - (1 - w.c) * (1 - w.i) * (1 - w.a);
  const impact = v.S === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15;
  const exploitability = 8.22 * w.av * w.ac * w.pr * w.ui;
  const score = impact <= 0 ? 0 : roundUp(Math.min((v.S === "U" ? 1 : 1.08) * (impact + exploitability), 10));
  return { vector: `CVSS:3.1/${METRICS.map((m) => `${m}:${v[m]}`).join("/")}`, score, rating: ratingOf(score) };
}

// CVSS 4.0 base scores (first.org/cvss/v4.0/specification-document, section 8). There is no
// formula: FIRST scored groups of similar vectors by hand, and a vector's score is its group's,
// less its average distance towards the next group down. The table and depths are from FIRST's
// calculator, github.com/FIRSTdotorg/cvss-v4-calculator at c5b0d409, Copyright (c) 2023
// FIRST.ORG, Inc., Red Hat, and contributors, under BSD-2-Clause (docs/THIRD-PARTY-NOTICES.md).
// Only the groups a base vector can reach or be measured against are kept.
const LEVELS_40 = {
  AV: { N: 0, A: 1, L: 2, P: 3 },
  AC: { L: 0, H: 1 },
  AT: { N: 0, P: 1 },
  PR: { N: 0, L: 1, H: 2 },
  UI: { N: 0, P: 1, A: 2 },
  VC: { H: 0, L: 1, N: 2 },
  VI: { H: 0, L: 1, N: 2 },
  VA: { H: 0, L: 1, N: 2 },
  // One up from the others: 0 is the environmental safety value, which a base vector can't have.
  SC: { H: 1, L: 2, N: 3 },
  SI: { H: 1, L: 2, N: 3 },
  SA: { H: 1, L: 2, N: 3 },
} as const;
type Metric40 = keyof typeof LEVELS_40;
const METRICS_40 = Object.keys(LEVELS_40) as Metric40[];

/** Rows: how easily it is reached (EQ1), how hard it is (EQ2), effect on other systems (EQ4). Columns: effect on the system itself (EQ3 and EQ6: 00, 01, 10, 11, 21). */
const GROUPS_40: Record<string, readonly number[]> = {
  "001": [10, 9.6, 9.3, 9.2, 7.9],
  "002": [9.3, 9, 8.8, 8, 6.9],
  "011": [9.5, 9.1, 9.2, 8.2, 7.1],
  "012": [9.2, 8.1, 8.4, 7, 6.3],
  "101": [9.4, 8.9, 8.6, 7.6, 6.5],
  "102": [8.7, 7.5, 7.2, 5.7, 5.3],
  "111": [9, 7.7, 7.4, 5.9, 5.8],
  "112": [7.7, 6.6, 6.1, 5.2, 2.3],
  "201": [8.6, 7.4, 7.2, 5.7, 4.7],
  "202": [7, 5.4, 5.3, 3.6, 2.4],
  "211": [7.3, 5.5, 6.1, 5.1, 2.4],
  "212": [5.4, 4.3, 4.6, 1.8, 1],
};

/** The base score for a CVSS 4.0 vector, or null when it isn't a complete, valid one. Threat and environmental metrics are refused, as for 3.1. */
export function scoreCvss40(input: string): CvssScore | null {
  const parts = input.trim().toUpperCase().split("/");
  if (parts.shift() !== "CVSS:4.0" || parts.length !== METRICS_40.length) return null;
  const v: Record<string, string> = {};
  for (const part of parts) {
    const [metric, value, extra] = part.split(":");
    if (!value || extra !== undefined || metric in v) return null;
    v[metric] = value;
  }
  if (!METRICS_40.every((m) => v[m] !== undefined && Object.hasOwn(LEVELS_40[m], v[m]))) return null;
  const vector = `CVSS:4.0/${METRICS_40.map((m) => `${m}:${v[m]}`).join("/")}`;
  if (["VC", "VI", "VA", "SC", "SI", "SA"].every((m) => v[m] === "N")) return { vector, score: 0, rating: "none" };

  const level = (m: Metric40) => (LEVELS_40[m] as Record<string, number>)[v[m]];
  const total = (...metrics: Metric40[]) => metrics.reduce((sum, m) => sum + level(m), 0);
  const reach = (["AV", "PR", "UI"] as const).filter((m) => level(m) === 0).length;
  const eq1 = reach === 3 ? 0 : reach === 0 || v.AV === "P" ? 2 : 1;
  const eq2 = total("AC", "AT") === 0 ? 0 : 1;
  const own = v.VC === "H" && v.VI === "H" ? 0 : v.VC === "H" || v.VI === "H" || v.VA === "H" ? 1 : 2;
  const eq4 = v.SC === "H" || v.SI === "H" || v.SA === "H" ? 1 : 2;

  const group = (a: number, b: number, d: number) => GROUPS_40[`${a}${b}${d}`];
  const column = [0, 2, 4][own];
  const here = group(eq1, eq2, eq4);
  const top = here[column];
  // For each part: the next group down, how far this vector is from the worst one in its own
  // group, and how deep that group is. Subtracted in turn is where the worst one starts.
  const steps: Array<[next: number | undefined, distance: number, depth: number]> = [
    [group(eq1 + 1, eq2, eq4)?.[column], total("AV", "PR", "UI") - [0, 1, 3][eq1], [1, 4, 5][eq1]],
    [group(eq1, eq2 + 1, eq4)?.[column], total("AC", "AT") - eq2, eq2 + 1],
    [[Math.max(here[1], here[2]), here[3], undefined][own], total("VC", "VI", "VA") - [0, 1, 3][own], [7, 8, 10][own]],
    [group(eq1, eq2, eq4 + 1)?.[column], total("SC", "SI", "SA") - [3, 6][eq4 - 1], [5, 4][eq4 - 1]],
    // How likely it is to be exploited (EQ5) is a threat metric. Left at its worst it moves nothing, but still counts in the average.
    [top, 0, 1],
  ];
  const lower = steps.filter((s): s is [number, number, number] => s[0] !== undefined);
  // In tenths, as FIRST's calculator works, so the few that land exactly half way round as theirs do.
  const mean = lower.reduce((sum, [next, distance, depth]) => sum + (top - next) * ((distance * 0.1) / (depth * 0.1)), 0) / lower.length;
  const score = Math.round((top - mean) * 10) / 10;
  return { vector, score, rating: ratingOf(score) };
}

/** Either version, and which it was. */
export function scoreCvss(input: string): (CvssScore & { version: "3.1" | "4.0" }) | null {
  const v3 = scoreCvss31(input);
  if (v3) return { version: "3.1", ...v3 };
  const v4 = scoreCvss40(input);
  return v4 && { version: "4.0", ...v4 };
}
