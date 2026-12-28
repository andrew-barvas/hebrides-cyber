import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import type { ApiSpecResult } from "@/lib/scanners/apiSpec";
import { ApiCoverageSection } from "./ApiCoverageSection";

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
