import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import { CheckedSection } from "./CheckedSection";

it("lists what wasn't checked, says when it's unknown, and is left out of older reports", () => {
  const { container, rerender } = render(<CheckedSection checked={{ ok: true, sites: [{ host: "a.test", scannedOn: null, gaps: [] }, { host: "b.test", scannedOn: "2026-12-20", gaps: [] }] }} />);
  expect(screen.getByText("Not scanned in this period")).toBeTruthy();
  expect(screen.queryByText("b.test")).toBeNull();
  rerender(<CheckedSection checked={{ ok: false }} />);
  expect(screen.getByText(/couldn't look this up/)).toBeTruthy();
  rerender(<CheckedSection />);
  expect(container.innerHTML).toBe("");
});
