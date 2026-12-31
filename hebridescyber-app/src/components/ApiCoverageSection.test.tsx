import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import type { ApiSpecResult } from "@/lib/scanners/apiSpec";
import { ApiCoverageSection, SignedInApiSection } from "./ApiCoverageSection";

const done: ApiSpecResult = {
  status: "completed",
  findings: [],
  endpointsTested: 1,
  endpointsTotal: 5,
  specSource: "stored",
  coverage: [
    { method: "GET", path: "/ok", state: "checked" },
    { method: "POST", path: "/pay", state: "skipped", reason: "It changes data." },
    { method: "GET", path: "/down", state: "failed", reason: "It didn't answer." },
  ],
};

describe("ApiCoverageSection", () => {
  it("counts what was checked and lists the gaps first, with the reason", () => {
    render(<ApiCoverageSection result={done} />);
    expect(screen.getByText(/1 of 5 checked, from the API file you uploaded/)).toBeInTheDocument();
    const rows = screen.getAllByRole("listitem", { hidden: true }).map((li) => li.textContent);
    expect(rows[0]).toContain("/downCouldn't checkIt didn't answer.");
    expect(rows[1]).toContain("/payNot checked");
    expect(rows[2]).toContain("/okChecked");
    expect(screen.getByText("And 2 more endpoints not listed here.")).toBeInTheDocument();
  });

  it("says so when the check failed, and shows nothing without an API or on older scans", () => {
    const { rerender, container } = render(<ApiCoverageSection result={{ status: "error", note: "x", findings: [], endpointsTested: 0, specSource: "none" }} />);
    expect(screen.getByText(/doesn't mean it's fine/)).toBeInTheDocument();
    rerender(<ApiCoverageSection result={{ status: "completed", findings: [], endpointsTested: 3, specSource: "stored" }} />);
    expect(container).toBeEmptyDOMElement();
    rerender(<ApiCoverageSection result={undefined} />);
    expect(container).toBeEmptyDOMElement();
  });
});

describe("SignedInApiSection", () => {
  const about = { endpointsTested: 1, endpointsTotal: 2, specSource: "stored" as const, coverage: [{ method: "GET", path: "/me", state: "checked" as const }, { method: "GET", path: "/orders/{id}", state: "skipped" as const, reason: "It needs a record's ID." }] };

  it("lists what was read with the sign-in, and why the rest wasn't", () => {
    render(<SignedInApiSection result={{ status: "completed", findings: [], ...about }} />);
    expect(screen.getByText(/1 of 2 read with this site's saved sign-in/)).toBeInTheDocument();
    expect(screen.getByText("It needs a record's ID.")).toBeInTheDocument();
  });

  it("says out loud when the sign-in didn't work", () => {
    render(<SignedInApiSection result={{ status: "error", findings: [], note: "The saved sign-in wasn't accepted." }} />);
    expect(screen.getByRole("status")).toHaveTextContent("wasn't accepted");
    expect(screen.queryByText(/read with this site/)).not.toBeInTheDocument();
  });

  it("is hidden when there is nothing to say", () => {
    const { container, rerender } = render(<SignedInApiSection result={undefined} />);
    rerender(<SignedInApiSection result={{ status: "not_applicable", findings: [] }} />);
    expect(container).toBeEmptyDOMElement();
  });
});
