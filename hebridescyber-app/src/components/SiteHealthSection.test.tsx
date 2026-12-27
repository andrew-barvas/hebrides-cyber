import { describe, expect, it } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import type { SiteHealth } from "@/lib/siteHealth";
import { SiteHealthSection } from "./SiteHealthSection";

const issue = (n: number, impact: "critical" | "minor" | "serious") => ({ id: `rule-${n}`, impact, help: `Problem ${n}`, helpUrl: `https://dequeuniversity.com/rules/axe/4.13/rule-${n}`, count: n, examples: [`#el-${n}`] });
const HEALTH: SiteHealth = {
  speed: { firstResponseMs: 180, firstPaintMs: 900, largestPaintMs: 4600, loadMs: 5200, requests: 84, bytes: 4_000_000 },
  accessibility: { rules: 40, issues: [issue(1, "minor"), issue(2, "critical"), issue(3, "serious"), issue(4, "minor"), issue(5, "minor"), issue(6, "minor")] },
  outside: { total: 2, sources: [{ host: "tags.test", requests: 12, scripts: 9, bytes: 1_000_000, slowestMs: 1400 }, { host: "fonts.test", requests: 1, scripts: 0, bytes: null, slowestMs: null }] },
};

describe("SiteHealthSection", () => {
  it("shows nothing for a scan from before this was measured", () => {
    const { container } = render(<SiteHealthSection health={undefined} history={[]} />);
    expect(container).toBeEmptyDOMElement();
  });

  it("says it is one visit and never part of the security score", () => {
    render(<SiteHealthSection health={HEALTH} history={[]} />);
    expect(screen.getByText(/doesn't change your security score/)).toBeInTheDocument();
    expect(screen.getByText(/one visit/)).toBeInTheDocument();
    expect(screen.getByText("4.6 s")).toBeInTheDocument();
    expect(screen.getByText(/^Slow/)).toBeInTheDocument();
  });

  it("lists accessibility problems worst first, a few at a time, and never claims the page passes", () => {
    render(<SiteHealthSection health={HEALTH} history={[]} />);
    const shown = () => screen.getAllByText(/^Problem \d$/).map((e) => e.textContent);
    expect(shown()).toEqual(["Problem 2", "Problem 3", "Problem 6", "Problem 5", "Problem 4"]);
    fireEvent.click(screen.getByRole("button", { name: "Show all 6" }));
    expect(shown()).toHaveLength(6);
    expect(screen.getByText(/find only some/)).toBeInTheDocument();
  });

  it("keeps the caveat when no problem was found", () => {
    render(<SiteHealthSection health={{ ...HEALTH, accessibility: { rules: 40, issues: [] } }} history={[]} />);
    expect(screen.getByText(/None of the 40 rules/)).toBeInTheDocument();
    expect(screen.getByText(/find only some/)).toBeInTheDocument();
  });

  it("shows an unknown size as unknown", () => {
    render(<SiteHealthSection health={HEALTH} history={[]} />);
    expect(screen.getByText(/fonts\.test/).closest("li")).toHaveTextContent("Size unknown");
    expect(screen.getByText(/tags\.test/).closest("li")).toHaveTextContent("12 files, 9 of them scripts");
  });

  it("says which parts weren't checked, not that they are fine", () => {
    render(<SiteHealthSection health={{ speed: null, accessibility: null, outside: null }} history={[]} />);
    expect(screen.getAllByText(/couldn't/)).toHaveLength(3);
    expect(screen.queryByText(/None of/)).toBeNull();
  });

  it("draws a trend once two visits have been timed", () => {
    const at = (d: number, ms: number) => ({ date: `2026-12-0${d}T10:00:00Z`, ms });
    const { rerender } = render(<SiteHealthSection health={HEALTH} history={[at(1, 1200)]} />);
    expect(screen.queryByRole("slider")).toBeNull();
    rerender(<SiteHealthSection health={HEALTH} history={[at(1, 1200), at(2, 4600)]} />);
    expect(screen.getByRole("slider")).toHaveAttribute("aria-valuetext", expect.stringContaining("4.6"));
  });
});
