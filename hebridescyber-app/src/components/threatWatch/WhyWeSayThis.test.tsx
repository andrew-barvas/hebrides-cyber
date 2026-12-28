import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import type { ListedExposure } from "@/lib/threatWatch/exposureList";
import { likelihoodText, WhyWeSayThis } from "./WhyWeSayThis";

const row = {
  asset: { label: "shop.example" },
  threat: { severity: "critical", kev: false, epss: 0.42 },
  priority: { score: 81, reason: "Critical severity, open to the internet" },
  evidence: { source: "web_scan", observed: { product: "nginx", version: "1.20.0", note: null }, ruleId: "nginx-old", catalogueVersion: 3, observedAt: "2026-12-20T00:00:00Z" },
  lastCheckedAt: "2026-12-24T00:00:00Z",
} as unknown as ListedExposure;
const value = (label: string) => screen.getByText(label).nextElementSibling?.textContent;

describe("WhyWeSayThis", () => {
  it("keeps severity, likelihood and the customer's own priority apart", () => {
    render(<WhyWeSayThis row={row} />);
    expect(value("How bad the flaw is")).toBe("critical");
    expect(value("Chance of attack, on anyone")).toBe("42% in the next 30 days");
    expect(value("Priority for you")).toBe("81 of 100: Critical severity, open to the internet");
  });

  it("shows what was seen, where, and both dates", () => {
    render(<WhyWeSayThis row={row} />);
    expect([value("Source"), value("Version"), value("Evidence from"), value("Answer worked out")]).toEqual(["Website scan", "1.20.0", "20 Dec 2026", "24 Dec 2026"]);
    expect(screen.queryByText("Note")).not.toBeInTheDocument();
  });

  it("never shows an unknown likelihood as unlikely", () => {
    expect([likelihoodText(null, false), likelihoodText(0.001, false), likelihoodText(null, true)]).toEqual(["Not known", "Under 1% in the next 30 days", "Already used in attacks"]);
  });
});
