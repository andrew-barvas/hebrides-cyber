// The Threat Watch engine bench: every fixture in fixtures.ts through the
// real engine, against expectations.json. Also run from the unit gate by
// src/lib/threatWatch/engine.test.ts.
import { describe, expect, it } from "vitest";
import { evaluateThreat } from "../../src/lib/threatWatch/engine";
import { RULE_SOURCES } from "../../src/lib/threatWatch/catalogue";
import { BENCH_CASES } from "./fixtures";
import expectations from "./expectations.json";

const cases = expectations.cases as Record<string, { verdict: string; confidence: string; reason: string }>;

describe("Threat Watch engine bench", () => {
  it("has an expectation for every fixture and a fixture for every rule source", () => {
    expect(new Set(BENCH_CASES.map((c) => c.id)).size).toBe(BENCH_CASES.length);
    expect(BENCH_CASES.map((c) => c.id).sort()).toEqual(Object.keys(cases).sort());
    for (const source of RULE_SOURCES) expect(BENCH_CASES.some((c) => c.rule.source === source), source).toBe(true);
  });

  it.each(BENCH_CASES.map((c) => [c.id, c] as const))("%s", (_id, c) => {
    const [a] = evaluateThreat({ version: 1, rules: [c.rule] }, [c.asset]);
    expect({ verdict: a.verdict, confidence: a.confidence, reason: a.reason }).toEqual(cases[c.id]);
  });
});
