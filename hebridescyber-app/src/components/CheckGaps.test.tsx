import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { CheckGaps } from "./CheckGaps";

it("names each check that didn't finish, and shows nothing when all did", () => {
  const { container, rerender } = render(<CheckGaps gaps={[{ key: "dns", name: "DNS and email protection", status: "error" }]} />);
  expect(screen.getByText("1 check didn't finish this time")).toBeTruthy();
  expect(screen.getByText("DNS and email protection: could not complete")).toBeTruthy();
  rerender(<CheckGaps gaps={[]} />);
  expect(container.innerHTML).toBe("");
});
