import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { CheckGaps } from "./CheckGaps";

it("names each check that didn't finish, and shows nothing when all did", () => {
  const { container, rerender } = render(<CheckGaps gaps={[{ key: "dns", name: "DNS and email protection", status: "error" }]} />);
  expect(screen.getByText("1 check didn't run in full")).toBeTruthy();
  expect(screen.getByText(/Scan again/)).toBeTruthy();
  expect(screen.getByText("DNS and email protection: could not complete")).toBeTruthy();
  rerender(<CheckGaps gaps={[{ key: "hibp", name: "Data breaches", status: "not_configured" }]} />);
  expect(screen.queryByText(/Scan again/)).toBeNull();
  rerender(<CheckGaps gaps={[{ key: "extended.customNuclei", name: "Your own checks", status: "paused" }]} />);
  expect(screen.getByText(/^Your own checks: paused/)).toBeTruthy();
  expect(screen.queryByText(/Scan again/)).toBeNull();
  rerender(<CheckGaps gaps={[]} />);
  expect(container.innerHTML).toBe("");
});
