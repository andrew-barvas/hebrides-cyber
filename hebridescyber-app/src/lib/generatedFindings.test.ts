// Rules that must hold for any set of findings, tried on made-up ones. The seed
// is fixed, so a failure repeats; the message names the round it happened in.
import { describe, expect, it } from "vitest";
import { diffFindings } from "./findingsDiff";
import { canDetectFromResults, planLifecycleSync, scanCoverage, type CurrentFinding, type LifecycleDbRow } from "./findingLifecycle";
import { scoreFromPenalties } from "./scanners/riskScore";
import type { Finding } from "./scanners";

/** mulberry32: small, seeded, and good enough to shuffle test data. */
function random(seed: number) {
  let a = seed;
  const next = () => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = <T,>(from: readonly T[]): T => from[Math.floor(next() * from.length)];
  const shuffle = <T,>(items: readonly T[]): T[] => items.map((v) => [next(), v] as const).sort((x, y) => x[0] - y[0]).map(([, v]) => v);
  return { next, pick, shuffle, chance: (p: number) => next() < p };
}

const ROUNDS = 400;
const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const CHECKS = ["tls", "headers", "dns", "exposure", "webapp"] as const;
const NOT_READ = ["error", "not_configured", "partial", "not_verified"] as const;

type Rng = ReturnType<typeof random>;

const makeFinding = (r: Rng, i: number): Finding => {
  const checkId = `${r.pick(CHECKS)}.check-${i}${r.chance(0.3) ? `:${r.pick(["a", "b.example", "443"])}` : ""}`;
  return {
    checkId,
    severity: r.pick(SEVERITIES),
    title: checkId,
    detail: "d",
    ...(r.chance(0.3) ? { cvssScore: Math.round(r.next() * 100) / 10 } : {}),
    ...(r.chance(0.3) ? { threatIntel: { knownExploited: r.chance(0.3), ransomware: r.chance(0.5), epss: r.next() } } : {}),
  } as Finding;
};
const makeFindings = (r: Rng): Finding[] => Array.from({ length: Math.floor(r.next() * 25) }, (_, i) => makeFinding(r, i));
const ids = (list: ReadonlyArray<{ checkId?: string }>) => list.map((f) => f.checkId).sort();

function everyRound(rule: (r: Rng, round: string) => void) {
  for (let i = 0; i < ROUNDS; i++) rule(random(i + 1), `round ${i}`);
}

describe("any set of findings", () => {
  it("compared with itself, in any order, has nothing new and nothing fixed", () => {
    everyRound((r, round) => {
      const findings = makeFindings(r);
      const diff = diffFindings(findings, r.shuffle(findings));
      expect([diff.added.length, diff.fixed.length, diff.unchanged.length], round).toEqual([0, 0, findings.length]);
    });
  });

  it("compared with another, puts each finding in one place, and the other way round swaps new and fixed", () => {
    everyRound((r, round) => {
      const all = makeFindings(r);
      const before = all.filter(() => r.chance(0.6));
      const after = all.filter(() => r.chance(0.6));
      const forward = diffFindings(after, before);
      const back = diffFindings(before, after);
      expect(ids([...forward.added, ...forward.unchanged]), round).toEqual(ids(after));
      expect(ids(forward.added), round).toEqual(ids(back.fixed));
      expect(ids(forward.fixed), round).toEqual(ids(back.added));
    });
  });

  it("scores the same in any order, from 0 to 100, and never better for one more finding", () => {
    everyRound((r, round) => {
      const findings = makeFindings(r);
      const score = scoreFromPenalties(findings);
      expect(score, round).toBeGreaterThanOrEqual(0);
      expect(score, round).toBeLessThanOrEqual(100);
      expect(scoreFromPenalties(r.shuffle(findings)), round).toBe(score);
      expect(scoreFromPenalties([...findings, makeFinding(r, 99)]), round).toBeLessThanOrEqual(score);
    });
  });
});

describe("a check that couldn't look", () => {
  const T0 = "2026-12-01T00:00:00.000Z";
  const T1 = "2026-12-02T00:00:00.000Z";
  const row = (f: Finding): LifecycleDbRow => ({
    owner: "o", target_host: "a.example", check_id: f.checkId!, severity: f.severity, title: f.title, source: "base",
    first_seen_at: T0, last_seen_at: T0, last_scan_id: "s0", resolved_at: null, sla_warned_at: null, sla_breach_notified_at: null,
  });
  const seen = (f: Finding): CurrentFinding => ({ checkId: f.checkId!, severity: f.severity, title: f.title, source: "base" });

  it("never marks its findings fixed, whatever else the scan found, and one that looked always does", () => {
    everyRound((r, round) => {
      const before = makeFindings(r);
      const after = before.filter(() => r.chance(0.5));
      const status = Object.fromEntries(CHECKS.map((c) => [c, r.chance(0.5) ? r.pick(NOT_READ) : "checked"]));
      const results = Object.fromEntries(CHECKS.map((c) => [c, { status: status[c] }]));
      const gone = before.filter((f) => !after.includes(f));
      const looked = gone.filter((f) => status[f.checkId!.split(".")[0]] === "checked");

      const plan = planLifecycleSync({ owner: "o", host: "a.example", scanId: "s1", scanAt: T1, existing: before.map(row), current: r.shuffle(after).map(seen), coverage: scanCoverage(null, results) });
      expect(ids(plan.filter((p) => p.resolved_at).map((p) => ({ checkId: p.check_id }))), round).toEqual(ids(looked));
      // The comparison customers read agrees with the record tickets close on.
      expect(ids(diffFindings(after, before, { canDetect: canDetectFromResults(results) }).fixed), round).toEqual(ids(looked));
    });
  });

  it("can name single findings it couldn't look at, and only those stay open", () => {
    everyRound((r, round) => {
      const before = makeFindings(r);
      const unread = before.filter(() => r.chance(0.4));
      const results = Object.fromEntries(CHECKS.map((c) => [c, { status: "checked", incompleteChecks: unread.map((f) => f.checkId).filter((id) => id!.startsWith(`${c}.`)) }]));
      const plan = planLifecycleSync({ owner: "o", host: "a.example", scanId: "s1", scanAt: T1, existing: before.map(row), current: [], coverage: scanCoverage(null, results) });
      expect(ids(plan.map((p) => ({ checkId: p.check_id }))), round).toEqual(ids(before.filter((f) => !unread.includes(f))));
    });
  });
});
