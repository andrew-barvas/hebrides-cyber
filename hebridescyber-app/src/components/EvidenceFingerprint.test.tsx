import { expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import EvidenceFingerprint from "./EvidenceFingerprint";

it("shows the fingerprint, and a later change with what it was", () => {
  const { container, rerender } = render(<EvidenceFingerprint sha256="aaa" shownSha256="aaa" changedAt={null} />);
  expect(screen.getByText("aaa")).toBeInTheDocument();
  expect(screen.queryByText(/Changed on/)).not.toBeInTheDocument();
  rerender(<EvidenceFingerprint sha256="bbb" shownSha256="aaa" changedAt="2026-12-24T10:00:00Z" />);
  expect(screen.getByText(/Changed on 2026-12-24, after it was first shared/)).toHaveTextContent("It was aaa.");
  // Changed and changed back: still says so.
  rerender(<EvidenceFingerprint sha256="aaa" shownSha256="aaa" changedAt="2026-12-24T10:00:00Z" />);
  expect(screen.getByText(/Changed on/)).not.toHaveTextContent("It was");
  rerender(<EvidenceFingerprint sha256={null} />);
  expect(container).toBeEmptyDOMElement();
});
