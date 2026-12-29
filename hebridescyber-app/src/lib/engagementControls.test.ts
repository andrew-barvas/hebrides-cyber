// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { describe, expect, it } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { AREA_CONTROLS, controlsFor, withControls } from "./engagementControls";
import { COVERAGE_AREA_IDS } from "./engagementCoverage";
import { controlsByFramework } from "./engagementReportRules";
import { ALL_CONTROLS_BY_FRAMEWORK, getComplianceRefs } from "./scanners/compliance";

const manual = { outcome: "confirmed", check_id: "manual:1a2b3c4d" };

describe("the table of areas", () => {
  it("decides every area, and cites only controls the scanner's own mapping has", () => {
    expect(Object.keys(AREA_CONTROLS).sort()).toEqual([...COVERAGE_AREA_IDS].sort());
    for (const [area, refs] of Object.entries(AREA_CONTROLS)) for (const r of refs) expect(ALL_CONTROLS_BY_FRAMEWORK[r.framework].has(r.control), `${area}: ${r.control}`).toBe(true);
  });
});

describe("controlsFor", () => {
  it("uses the scanner's mapping for a scan's finding, and never guesses from its area", () => {
    expect(controlsFor({ outcome: "confirmed", check_id: "tls.no-https" }, null).map((r) => r.control)).toEqual(getComplianceRefs("tls.no-https").map((r) => r.control));
    expect(controlsFor({ outcome: "confirmed", check_id: "not.mapped" }, "ATHZ")).toEqual([]);
  });

  it("uses the area for one found by hand or brought in, and shows none without an honest match", () => {
    for (const check_id of [manual.check_id, "import:nessus:104743"]) expect(controlsFor({ outcome: "confirmed", check_id }, "ATHZ")).toContainEqual({ framework: "owasp-top-10", framework_name: "OWASP Top 10", control: "A01:2025 – Broken Access Control" });
    for (const area of [null, "AFLO", "ZZZZ"]) expect(controlsFor(manual, area)).toEqual([]);
  });

  it("is for confirmed findings only", () => {
    for (const outcome of ["not_confirmed", "not_tested", "false_positive"]) expect(controlsFor({ ...manual, outcome }, "ATHZ")).toEqual([]);
  });
});

describe("withControls", () => {
  const db = () => fakeDb({ engagement_findings: [{ engagement_id: "e1", host: "a.example", check_id: manual.check_id, area: "CRYP" }, { engagement_id: "e2", host: "a.example", check_id: manual.check_id, area: "ATHZ" }] });
  const run = (d: ReturnType<typeof fakeDb>, items: Array<{ host: string; check_id: string; outcome: string }>) => withControls(d as unknown as SupabaseClient, "e1", items);

  it("finds the area on this engagement's own finding", async () => {
    const got = await run(db(), [{ ...manual, host: "a.example" }]);
    expect(got.ok && got.data[0].control_refs.map((r) => r.control)).toContain("A04:2025 – Cryptographic Failures");
  });

  it("fails when the areas can't be read, rather than showing none", async () => {
    const d = db();
    d.failing.engagement_findings = { message: "down" };
    expect((await run(d, [{ ...manual, host: "a.example" }])).ok).toBe(false);
  });
});

it("groups by framework, in order", () => {
  expect(controlsByFramework(controlsFor(manual, "CONF")).map((g) => [g.name, g.controls.length])).toEqual([["Cyber Essentials", 1], ["OWASP Top 10", 1], ["CIS Controls v8", 1], ["ISO 27001", 1], ["PCI DSS", 1]]);
});
