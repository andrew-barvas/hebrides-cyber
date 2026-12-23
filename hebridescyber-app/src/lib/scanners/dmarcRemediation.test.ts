import { describe, expect, it } from "vitest";
import { dmarcNoReportingRemediation, dmarcNoneRemediation, dmarcPartialRemediation, DMARC_MISSING, withDmarcTags } from "./remediationText";

const LIVE = "v=DMARC1; p=none; rua=mailto:reports@x.test; adkim=s;";

describe("DMARC advice is built from the live record", () => {
  it("changes only the policy and keeps every other tag", () => {
    expect(withDmarcTags(LIVE, { p: "quarantine" })).toBe("v=DMARC1; p=quarantine; rua=mailto:reports@x.test; adkim=s");
    expect(dmarcNoneRemediation(LIVE)).toContain("v=DMARC1; p=quarantine; rua=mailto:reports@x.test; adkim=s\n");
  });

  it("removes pct without changing the policy", () => {
    expect(dmarcPartialRemediation("v=DMARC1;p=quarantine;pct=50;rua=mailto:r@x.test")).toContain("\nv=DMARC1; p=quarantine; rua=mailto:r@x.test\n");
  });

  it("asks for an address when there is none, and doesn't when there is", () => {
    expect(dmarcNoneRemediation("v=DMARC1; p=none")).toContain("no `rua=` address");
    expect(dmarcNoneRemediation(LIVE)).not.toContain("no `rua=` address");
    expect(dmarcNoReportingRemediation("v=DMARC1; p=reject")).toContain("v=DMARC1; p=reject; rua=mailto:<an address you read>");
  });

  it("points out a subdomain policy that would stay off", () => {
    expect(dmarcNoneRemediation("v=DMARC1; p=none; sp=none")).toContain("sp=none");
  });

  it("falls back to a bare record when a stored scan has none", () => {
    expect(dmarcNoneRemediation(null)).toContain("v=DMARC1; p=quarantine\n");
  });

  it("can't be broken out of its code block by the record's own text", () => {
    expect(withDmarcTags("v=DMARC1; p=none; x=```\n# hi", { p: "reject" })).toBe("v=DMARC1; p=reject; x=# hi");
  });

  it("never offers an example address that could be published as it stands", () => {
    for (const text of [DMARC_MISSING, dmarcNoneRemediation(null), dmarcPartialRemediation(null), dmarcNoReportingRemediation(null)]) expect(text).not.toContain("@example.com");
  });
});
