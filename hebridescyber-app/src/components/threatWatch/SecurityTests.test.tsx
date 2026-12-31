import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { TestResult } from "@/lib/engagementThreats";
import { SecurityTests } from "./SecurityTests";

const result = (over: Partial<TestResult> = {}): TestResult => ({ engagementId: "e1", reference: "REF-1", title: "Old Widget", cves: ["CVE-2026-1"], confirmedAt: "2026-12-06T00:00:00Z", retest: { status: "not_retested", at: null }, disagreement: null, ...over });

describe("SecurityTests", () => {
  it("shows nothing to someone who may not see tests, or when there are none", () => {
    const { container, rerender } = render(<SecurityTests tests={[]} />);
    expect(container).toBeEmptyDOMElement();
    rerender(<SecurityTests tests={undefined} />);
    expect(container).toBeEmptyDOMElement();
  });
  it("links to the test and says when the two disagree", () => {
    render(<SecurityTests tests={[result({ retest: { status: "fixed", at: "2026-12-20T00:00:00Z" }, disagreement: "Still open here." })]} />);
    expect(screen.getByRole("link", { name: "See test REF-1" })).toHaveAttribute("href", "/dashboard/engagements/e1");
    expect(screen.getByText(/Fixed when tested again on 20 Dec 2026\./)).toBeInTheDocument();
    expect(screen.getByText("Still open here.")).toBeInTheDocument();
  });
  it("says it couldn't check, never that nothing was found", () => {
    render(<SecurityTests tests={null} />);
    expect(screen.getByText(/couldn't check whether a security test found this/)).toBeInTheDocument();
  });
});
