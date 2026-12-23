import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import PrivacyPage from "./page";

// Where package names are sent: src/lib/scanners/osv.ts, depsDev.ts and typosquatRisk.ts.
describe("Privacy policy: software package lookups", () => {
  const section = () => screen.getByRole("heading", { name: "Software package lookups" }).nextElementSibling?.textContent ?? "";

  it("names every outside service that is told about a customer's packages", () => {
    render(<PrivacyPage />);
    for (const service of ["OSV.dev", "deps.dev", "npm", "PyPI"]) expect(section()).toContain(service);
  });

  it("says what is sent, that private names are included, and what is not sent", () => {
    render(<PrivacyPage />);
    expect(section()).toContain("names and version numbers");
    expect(section()).toContain("including any private packages");
    expect(section()).toMatch(/do not send them your source code/);
  });
});
