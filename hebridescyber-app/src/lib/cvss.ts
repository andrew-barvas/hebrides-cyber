// CVSS 3.1 base scores, worked out from the vector an analyst enters for a
// finding (first.org/cvss/v3.1/specification-document, section 7.1). Pure, and
// only the base metrics: a vector with temporal or environmental ones is
// refused rather than scored as if they weren't there.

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
