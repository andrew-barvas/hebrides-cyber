import { describe, it, expect } from "vitest";
import { getComplianceRefs, currentComplianceRefs, COMPLIANCE_FRAMEWORK_LABELS, ALL_CONTROLS_BY_FRAMEWORK } from "./compliance";

describe("current editions", () => {
  it("never cites a replaced edition, or an unresolved topic", () => {
    const all = Object.values(ALL_CONTROLS_BY_FRAMEWORK).flatMap((s) => [...s]);
    expect(all.filter((c) => /topic:|:20(13|17|21)\b/.test(c))).toEqual([]);
    // ISO 27001:2022 Annex A has themes 5 to 8 only; 2013 went to A.18.
    for (const c of ALL_CONTROLS_BY_FRAMEWORK["iso-27001"]) expect(c).toMatch(/^A\.[5-8]\.\d+ – /);
    for (const c of ALL_CONTROLS_BY_FRAMEWORK["owasp-top-10"]) expect(c).toMatch(/^A(0[1-9]|10):2025 – /);
  });

  it.each([
    ["sqlmap.sqli", "A.8.28"],
    ["tls.no-https", "A.8.24"],
    ["headers.missing-critical", "A.8.9"],
  ])("gives %s its own ISO control, %s", (checkId, control) => {
    expect(getComplianceRefs(checkId).filter((r) => r.framework === "iso-27001").map((r) => r.control.split(" ")[0])).toContain(control);
  });

  it("refreshes labels stored by an older scan, and keeps them only for a check that is gone", () => {
    const old = [{ framework: "owasp-top-10" as const, control: "A03:2021 – Injection" }];
    expect(currentComplianceRefs({ checkId: "sqlmap.sqli", complianceRefs: old })).toEqual(getComplianceRefs("sqlmap.sqli"));
    expect(getComplianceRefs("gone.check")).toEqual([]);
    expect(currentComplianceRefs({ checkId: "gone.check", complianceRefs: old })).toEqual([{ framework: "owasp-top-10", control: "A05:2025 – Injection" }]);
    const kept = [{ framework: "cyber-essentials" as const, control: "Secure configuration" }];
    expect(currentComplianceRefs({ checkId: "gone.check", complianceRefs: kept })).toEqual(kept);
    expect(currentComplianceRefs({ checkId: "gone.check" })).toEqual([]);
  });
});

describe("a check that is gone, with labels from an older edition", () => {
  // A label that matches no control we list would leave that control looking clean.
  it.each([
    ["owasp-top-10", "A01:2021 – Broken Access Control"],
    ["owasp-top-10", "A02:2021 – Cryptographic Failures"],
    ["owasp-top-10", "A03:2021 – Injection"],
    ["owasp-top-10", "A05:2021 – Security Misconfiguration"],
    ["owasp-top-10", "A06:2021 – Vulnerable and Outdated Components"],
    ["owasp-top-10", "A07:2021 – Identification and Authentication Failures"],
    ["owasp-top-10", "A08:2021 – Software and Data Integrity Failures"],
    ["iso-27001", "A.8 – Asset Management"],
    ["iso-27001", "A.9 – Access Control"],
    ["iso-27001", "A.12 – Operations Security"],
    ["iso-27001", "A.13 – Communications Security"],
    ["iso-27001", "A.18 – Compliance"],
  ] as const)("%s %s still counts against a control we list", (framework, control) => {
    const now = currentComplianceRefs({ checkId: "gone.check", complianceRefs: [{ framework, control }] });
    expect(now.length).toBeGreaterThan(0);
    for (const r of now) expect(ALL_CONTROLS_BY_FRAMEWORK[r.framework].has(r.control)).toBe(true);
  });

  it("uses the rest of the finding's labels to choose the ISO control", () => {
    const now = currentComplianceRefs({ checkId: "gone.check", complianceRefs: [{ framework: "owasp-top-10", control: "A06:2021 – Vulnerable and Outdated Components" }, { framework: "iso-27001", control: "A.12 – Operations Security" }] });
    expect(now.map((r) => r.control.split(" ")[0])).toEqual(["A03:2025", "A.8.8"]);
  });
});

describe("getComplianceRefs", () => {
  it("returns an empty array for an undefined checkId", () => {
    expect(getComplianceRefs(undefined)).toEqual([]);
  });

  it("returns an empty array for a checkId with no mapping (deliberately uncategorised)", () => {
    expect(getComplianceRefs("some-check-nobody-has-mapped-yet")).toEqual([]);
  });

  it("returns real refs for a directly-mapped checkId", () => {
    const refs = getComplianceRefs("sqlmap.sqli");
    expect(refs.length).toBeGreaterThan(0);
    expect(refs).toContainEqual({ framework: "owasp-top-10", control: "A05:2025 – Injection" });
  });

  it("matches on the checkId's base, before the first colon", () => {
    const withoutKey = getComplianceRefs("sqlmap.sqli");
    const withKey = getComplianceRefs("sqlmap.sqli:id");
    expect(withKey).toEqual(withoutKey);
  });

  it("gives the commix check the same OWASP injection mapping as sqlmap", () => {
    const sqlmapRefs = getComplianceRefs("sqlmap.sqli");
    expect(getComplianceRefs("commix.command-injection")).toEqual(sqlmapRefs);
  });

  it("maps a representative checkId to all four newly added frameworks", () => {
    const refs = getComplianceRefs("tls.no-https");
    const frameworks = refs.map((r) => r.framework);
    expect(frameworks).toContain("pci-dss");
    expect(frameworks).toContain("iso-27001");
    expect(frameworks).toContain("nis2");
    expect(frameworks).toContain("dora");
  });

  it("only uses the part before the first colon even with multiple colons in the key", () => {
    // dependency-manifest.npm findings key on "<checkId>:<package-name>",
    // and package names can't contain a colon, but this guards the
    // indexOf(":")-based split logic itself against a multi-colon key.
    const refs = getComplianceRefs("dependency-manifest.npm:some:weird:key");
    expect(refs).toEqual(getComplianceRefs("dependency-manifest.npm"));
  });
});

describe("COMPLIANCE_FRAMEWORK_LABELS", () => {
  it("has a human-readable label for every framework getComplianceRefs can return", () => {
    const frameworks = new Set(getComplianceRefs("sqlmap.sqli").map((r) => r.framework));
    for (const framework of frameworks) {
      expect(COMPLIANCE_FRAMEWORK_LABELS[framework]).toBeTruthy();
    }
    expect(Object.keys(COMPLIANCE_FRAMEWORK_LABELS)).toEqual([
      "cyber-essentials",
      "owasp-top-10",
      "cis-controls-v8",
      "cis-m365",
      "iso-27001",
      "pci-dss",
      "nis2",
      "dora",
      "soc2",
      "hipaa",
    ]);
  });
});

describe("ALL_CONTROLS_BY_FRAMEWORK", () => {
  it("has one entry per framework, none empty", () => {
    expect(Object.keys(ALL_CONTROLS_BY_FRAMEWORK)).toEqual([
      "cyber-essentials",
      "owasp-top-10",
      "cis-controls-v8",
      "cis-m365",
      "iso-27001",
      "pci-dss",
      "nis2",
      "dora",
      "soc2",
      "hipaa",
    ]);
    for (const controls of Object.values(ALL_CONTROLS_BY_FRAMEWORK)) {
      expect(controls.size).toBeGreaterThan(0);
    }
  });

  it("includes every control a real mapped checkId cites", () => {
    for (const ref of getComplianceRefs("sqlmap.sqli")) {
      expect(ALL_CONTROLS_BY_FRAMEWORK[ref.framework].has(ref.control)).toBe(true);
    }
  });

  it("is derived from COMPLIANCE_MAP, not a hand-maintained duplicate that could omit a control", () => {
    // Injection is cited by sqlmap.sqli/commix.command-injection —
    // confirms the derivation actually walks every entry, not just the
    // first one found per framework.
    expect(ALL_CONTROLS_BY_FRAMEWORK["owasp-top-10"].has("A05:2025 – Injection")).toBe(true);
    expect(ALL_CONTROLS_BY_FRAMEWORK["cyber-essentials"].has("Secure configuration")).toBe(true);
  });
});

describe("SOC 2 / HIPAA crosswalk", () => {
  const frameworkRefs = (checkId: string, framework: string) =>
    getComplianceRefs(checkId).filter((r) => r.framework === framework).map((r) => r.control);

  it("maps transport-security checks to data-in-transit controls", () => {
    expect(frameworkRefs("tls.no-https", "soc2")).toContain("CC6.7 – Protection of Data in Transmission");
    expect(frameworkRefs("tls.no-https", "hipaa")).toContain("§164.312(e)(1) – Transmission Security");
  });

  it("maps access and authentication checks separately", () => {
    expect(frameworkRefs("business-logic.predictable-ids", "hipaa")).toContain("§164.312(a)(1) – Access Control");
    expect(frameworkRefs("business-logic.no-rate-limit", "hipaa")).toContain("§164.312(d) – Person or Entity Authentication");
    expect(frameworkRefs("business-logic.no-rate-limit", "soc2")).toContain("CC6.1 – Logical Access Security");
  });

  it("maps configuration and vulnerability checks to detection / periodic evaluation", () => {
    expect(frameworkRefs("headers.missing-critical", "soc2")).toContain("CC7.1 – Detection of Vulnerabilities and Configuration Changes");
    expect(frameworkRefs("headers.missing-critical", "hipaa")).toContain("§164.308(a)(8) – Evaluation (Periodic Technical Review)");
  });

  it("maps integrity checks (script inventory) to the HIPAA integrity standard", () => {
    expect(frameworkRefs("script-inventory.unreviewed", "hipaa")).toContain("§164.312(c)(1) – Integrity");
  });

  it("never adds a control twice, and keeps the curated refs first and untouched", () => {
    const refs = getComplianceRefs("headers.missing-critical");
    expect(new Set(refs.map((r) => `${r.framework}|${r.control}`)).size).toBe(refs.length);
    expect(refs[0]).toEqual({ framework: "cyber-essentials", control: "Secure configuration" });
  });

  it("leaves unmapped checks unmapped, and gives no HIPAA ref where nothing fits", () => {
    expect(getComplianceRefs("some-check-nobody-has-mapped-yet")).toEqual([]);
    expect(getComplianceRefs("dns.spf-missing").some((r) => r.framework === "hipaa")).toBe(false);
  });

  it("labels the new frameworks", () => {
    expect(COMPLIANCE_FRAMEWORK_LABELS.soc2).toBe("SOC 2");
    expect(COMPLIANCE_FRAMEWORK_LABELS.hipaa).toBe("HIPAA");
  });
});
