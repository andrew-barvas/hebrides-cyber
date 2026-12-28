import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import EngagementTotalsBar from "./EngagementTotalsBar";

describe("EngagementTotalsBar", () => {
  it("shows each count, and what ends soon", () => {
    render(<EngagementTotalsBar totals={{ settingUp: 3, testing: 2, endingSoon: 1, overdue: 4, reporting: 0 }} />);
    expect(screen.getByText("Being set up").nextElementSibling).toHaveTextContent("3");
    expect(screen.getByText("1 ending within 7 days")).toBeInTheDocument();
    expect(screen.getByText("Past their end date").nextElementSibling).toHaveTextContent("4");
  });

  it("never shows a failed count as zero", () => {
    render(<EngagementTotalsBar totals={null} />);
    expect(screen.getByText(/couldn't count/)).toBeInTheDocument();
    expect(screen.queryByText("0")).not.toBeInTheDocument();
  });
});
