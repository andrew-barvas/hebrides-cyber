import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { MAX_PENALTY_PER_FINDING, SEVERITY_PENALTY, scoreLabel } from "@/lib/scanners/riskScore";
import HowScoringWorksPage from "./page";

const effect = (what: string | RegExp) => screen.getByRole("rowheader", { name: what }).nextElementSibling?.textContent;

describe("/how-scoring-works", () => {
  it("shows the numbers the score is really worked out with", () => {
    render(<HowScoringWorksPage />);
    expect(effect("High")).toBe(String(SEVERITY_PENALTY.high));
    expect(effect("Known to be used in ransomware attacks")).toBe("×2");
    expect(effect(/How easy it looks/)).toBe("×0.7 to ×1.3");
    expect(effect("Good")).toBe("80 to 100");
    expect(effect("Fair")).toBe("60 to 79");
    expect(screen.getByText(new RegExp(`never takes off more than ${MAX_PENALTY_PER_FINDING}`))).toBeInTheDocument();
  });

  it("doesn't let a high score read as a clean bill of health", () => {
    render(<HowScoringWorksPage />);
    expect(screen.getByText(/not that a site is secure/)).toBeInTheDocument();
    expect(screen.getByText(/isn't a certificate, an audit or a penetration test/)).toBeInTheDocument();
  });
});

describe("scoreLabel", () => {
  it.each([[100, "Good"], [80, "Good"], [79, "Fair"], [59, "Poor"], [39, "Critical"], [0, "Critical"]])("%i is %s", (n, label) => {
    expect(scoreLabel(n)).toBe(label);
  });
});
