import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import PlanEndNote from "./PlanEndNote";

describe("PlanEndNote", () => {
  it("says when a given plan ends and that it's free", () => {
    render(<PlanEndNote endsOn="2027-02-20" />);
    expect(screen.getByText("Free until the end of 20 February 2027. It then stops by itself, with nothing to pay or cancel.")).toBeInTheDocument();
  });

  it("says nothing without an end date", () => {
    const { container } = render(<PlanEndNote endsOn={null} />);
    expect(container).toBeEmptyDOMElement();
  });
});
