import { describe, it, expect } from "vitest";
import { CE_CONTROLS, CE_QUESTIONS, combineReadiness, type CeAnswer } from "./ceSelfAssessment";
import { summariseCeDevices } from "./deviceAgent/ceEvidence";
import type { CeReadinessReport, CeControl, CeControlAssessment } from "./cyberEssentialsReadiness";

/** A scan report where every control carries the given status, no gaps. */
function scanReport(status: CeControlAssessment["status"], gaps: Partial<Record<CeControl, string[]>> = {}): CeReadinessReport {
  return {
    overall_status: "partial",
    score: 0,
    recommendation: "",
    controls: CE_CONTROLS.map((control) => ({
      control,
      status,
      findings: [],
      evidence: [],
      gaps: gaps[control] ?? [],
    })),
  };
}

/** One answer per question with the given value. */
function allAnswers(value: CeAnswer["answer"]): CeAnswer[] {
  return CE_QUESTIONS.map((q) => ({ questionKey: q.key, answer: value }));
}

describe("CE_QUESTIONS catalogue", () => {
  it("has unique keys, each mapped to a real control", () => {
    const keys = CE_QUESTIONS.map((q) => q.key);
    expect(new Set(keys).size).toBe(keys.length);
    for (const q of CE_QUESTIONS) expect(CE_CONTROLS).toContain(q.control);
  });

  it("covers all five controls", () => {
    for (const control of CE_CONTROLS) {
      expect(CE_QUESTIONS.some((q) => q.control === control)).toBe(true);
    }
  });
});

describe("what devices report", () => {
  const devices = (firewall: string) =>
    summariseCeDevices([{ name: "ANNA-LAPTOP", last_seen_at: "2026-12-31T08:00:00Z", token_expires_at: "2027-06-01T00:00:00Z", patch_status: "passes", posture: { items: [{ id: "firewall", state: firewall, detail: null }] }, last_match: null }], new Date("2026-12-31T12:00:00Z"));
  const host = (answers: CeAnswer[], firewall: string) => {
    const control = combineReadiness(scanReport("pass"), answers, devices(firewall)).controls[0];
    return { control, q: control.questions.find((x) => x.key === "firewalls.host")! };
  };

  it.each([["yes", 'You answered "Yes", but the firewall is off on 1 of your 1 device'], ["na", 'You answered "Not applicable", but the firewall is off']] as const)("%s stops counting when a device contradicts it", (answer, gap) => {
    const { control, q } = host(allAnswers(answer), "problem");
    expect(q.status).toBe("partial");
    expect(control.status).toBe("partial");
    expect(control.gaps[0]).toContain(gap);
    expect(control.gaps[0]).not.toContain("ANNA");
  });

  it("never answers for the customer, or softens what they said", () => {
    expect(host([], "ok").q).toMatchObject({ answer: null, status: "unanswered", conflict: null });
    expect(host(allAnswers("no"), "problem").q).toMatchObject({ status: "gap", conflict: null });
    expect(host(allAnswers("yes"), "unknown").control.status).toBe("pass");
  });
});

describe("combineReadiness", () => {
  it("is partial with everything unanswered and no scan", () => {
    const report = combineReadiness(null, []);
    expect(report.overall_status).toBe("partial");
    expect(report.answered).toBe(0);
    expect(report.total_questions).toBe(CE_QUESTIONS.length);
    // Every control partial (unanswered questions), none pass.
    expect(report.controls.every((c) => c.status === "partial")).toBe(true);
    expect(report.score).toBe(0);
  });

  it("is ready when scan passes and every answer is satisfied", () => {
    const report = combineReadiness(scanReport("pass"), allAnswers("yes"));
    expect(report.overall_status).toBe("ready");
    expect(report.score).toBe(100);
    expect(report.answered).toBe(CE_QUESTIONS.length);
    expect(report.controls.every((c) => c.status === "pass")).toBe(true);
  });

  it("treats 'na' as satisfied", () => {
    const report = combineReadiness(scanReport("pass"), allAnswers("na"));
    expect(report.overall_status).toBe("ready");
  });

  it("a single 'No' answer fails that control and the overall report", () => {
    const answers = allAnswers("yes");
    const firewallQ = CE_QUESTIONS.find((q) => q.control === "Firewalls and internet gateways")!;
    answers.find((a) => a.questionKey === firewallQ.key)!.answer = "no";
    const report = combineReadiness(scanReport("pass"), answers);
    expect(report.overall_status).toBe("not-ready");
    const firewalls = report.controls.find((c) => c.control === "Firewalls and internet gateways")!;
    expect(firewalls.status).toBe("fail");
    expect(firewalls.gaps.some((g) => g.startsWith('You answered "No"'))).toBe(true);
  });

  it("takes the worse of scan and questionnaire per control", () => {
    // Scan fails one control; answers all satisfied → that control still fails.
    const report = combineReadiness(scanReport("fail"), allAnswers("yes"));
    expect(report.overall_status).toBe("not-ready");
    expect(report.controls.every((c) => c.status === "fail")).toBe(true);
  });

  it("a scan 'not-assessed' is neutral — the questionnaire still decides", () => {
    const report = combineReadiness(scanReport("not-assessed"), allAnswers("yes"));
    expect(report.overall_status).toBe("ready");
  });

  it("surfaces scan gaps with a 'Scan:' prefix", () => {
    const report = combineReadiness(
      scanReport("partial", { "Secure configuration": ["No Content Security Policy"] }),
      allAnswers("yes")
    );
    const config = report.controls.find((c) => c.control === "Secure configuration")!;
    expect(config.gaps).toContain("Scan: No Content Security Policy");
  });

  it("ignores answers whose key isn't in the catalogue", () => {
    const report = combineReadiness(scanReport("pass"), [
      ...allAnswers("yes"),
      { questionKey: "removed.question", answer: "no" },
    ]);
    // The stray "no" must not pull any control to fail.
    expect(report.overall_status).toBe("ready");
    expect(report.answered).toBe(CE_QUESTIONS.length);
  });

  it("a 'partial' answer makes the control partial, not fail", () => {
    const answers = allAnswers("yes");
    answers[0].answer = "partial";
    const report = combineReadiness(scanReport("pass"), answers);
    expect(report.overall_status).toBe("partial");
  });

  it("counts answered questions and prompts to finish when some are blank", () => {
    const half = allAnswers("yes").slice(0, 3);
    const report = combineReadiness(scanReport("pass"), half);
    expect(report.answered).toBe(3);
    expect(report.recommendation).toContain("remaining");
  });
});

describe("the April 2026 rules", () => {
  const FAILS_ALONE = ["user-access.mfa", "user-access.mfa-admins", "updates.patch-window", "updates.patch-window-apps"];
  const withAnswer = (key: string, answer: CeAnswer["answer"]) => allAnswers("yes").map((a) => (a.questionKey === key ? { ...a, answer } : a));

  it("marks the questions that fail the whole assessment by themselves", () => {
    expect(CE_QUESTIONS.filter((q) => q.failsAlone).map((q) => q.key)).toEqual(FAILS_ALONE);
  });

  it.each(FAILS_ALONE)("isn't ready when %s is only partly in place, and names it first", (key) => {
    const report = combineReadiness(scanReport("pass"), withAnswer(key, "partial"));
    expect(report.overall_status).toBe("not-ready");
    expect(report.automaticFails).toEqual([CE_QUESTIONS.find((q) => q.key === key)!.prompt]);
    expect(report.recommendation).toMatch(/^1 answer would fail the whole assessment/);
  });

  it("has nothing to fail on when they're met, not answered or don't apply", () => {
    expect(combineReadiness(scanReport("pass"), allAnswers("yes")).automaticFails).toEqual([]);
    expect(combineReadiness(scanReport("pass"), allAnswers("na")).automaticFails).toEqual([]);
    expect(combineReadiness(scanReport("pass"), []).automaticFails).toEqual([]);
  });

  it("goes by the list of cloud services over a Yes, and over no answer", () => {
    const cloud = [{ name: "Xero", mfa: "admins" as const }];
    for (const answers of [allAnswers("yes"), []]) {
      const report = combineReadiness(scanReport("pass"), answers, null, cloud);
      const question = report.controls.flatMap((c) => c.questions).find((q) => q.key === "user-access.mfa")!;
      expect(question).toMatchObject({ status: "gap", cloudGap: "MFA isn't on for everyone who uses Xero" });
      expect(report.automaticFails).toEqual([question.prompt]);
      expect(report.controls.find((c) => c.control === "User access control")!.gaps).toContain(`MFA isn't on for everyone who uses Xero: ${question.prompt}`);
    }
  });

  it("keeps a device's contradiction as something to check, not an automatic fail", () => {
    const late = summariseCeDevices([{ name: "A", last_seen_at: "2027-01-01T00:00:00Z", token_expires_at: "2028-01-01T00:00:00Z", patch_status: "fails", posture: null, last_match: null }], new Date("2027-01-01T01:00:00Z"));
    const report = combineReadiness(scanReport("pass"), allAnswers("yes"), late);
    expect(report.automaticFails).toEqual([]);
    expect(report.overall_status).toBe("partial");
  });
});
