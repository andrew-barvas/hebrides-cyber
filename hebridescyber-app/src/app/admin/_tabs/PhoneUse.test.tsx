import { expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import PhoneUse from "./PhoneUse";

it("shows each week's share, and never shows an unknown one as nought", () => {
  render(<PhoneUse weeks={[{ countedOn: "2027-01-11", people: 10, onPhone: 4, notKnown: 0, phoneAlerts: 1 }, { countedOn: "2027-01-04", people: 2, onPhone: 0, notKnown: 2, phoneAlerts: 0 }]} />);
  expect(screen.getByText(/4 of 10 people used it on a phone \(40%/)).toBeInTheDocument();
  expect(screen.getByText(/to 11 January/)).toHaveTextContent("40%");
  expect(screen.getByText(/to 4 January/)).toHaveTextContent("Not known");
});

it("tells not counted yet from couldn't be read", () => {
  const { rerender } = render(<PhoneUse weeks={[]} />);
  expect(screen.getByText(/Not counted yet/)).toBeInTheDocument();
  rerender(<PhoneUse weeks={null} />);
  expect(screen.getByText("Couldn't read phone use.")).toBeInTheDocument();
});
