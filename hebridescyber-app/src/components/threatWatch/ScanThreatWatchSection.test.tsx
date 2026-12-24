import { describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { ScanThreatWatchSection } from "./ScanThreatWatchSection";

const stored = {
  schema: 1,
  status: "checked",
  evaluatedAt: "2026-12-15T09:00:00.000Z",
  threatsChecked: 4,
  serviceScanFailed: false,
  truncated: false,
  items: [
    {
      threatId: "t1",
      slug: "nemesiis",
      version: 2,
      name: "NemesIIS <script>",
      severity: "critical",
      cves: ["CVE-2026-0001"],
      kev: true,
      verdict: "possibly_exposed",
      assets: [
        { kind: "web_host", key: "shop.example", verdict: "possibly_exposed", confidence: "low", reason: "version_unknown", product: "IIS", version: null, packagedBy: null, note: null, feature: null },
        { kind: "service", key: "shop.example:443/tcp", verdict: "error", confidence: "low", reason: "source_failed", product: null, version: null, packagedBy: null, note: "nmap timed out", feature: null },
      ],
    },
  ],
};
const findings = [{ checkId: "fp.iis", cveIds: ["CVE-2026-0001"], title: "Outdated IIS" }];

describe("ScanThreatWatchSection", () => {
  it("lists each matched threat with its verdicts in words, as text, linked to the threat page", () => {
    render(<ScanThreatWatchSection value={stored} plan="pro" findings={findings} />);
    const section = screen.getByRole("region", { name: "// threat watch" });
    expect(within(section).getByText(/checked against 4 published threats on 15 Dec 2026/)).toBeInTheDocument();
    const link = within(section).getByRole("link", { name: "NemesIIS <script>" });
    expect(link).toHaveAttribute("href", "/dashboard/threats/nemesiis");
    expect(within(section).getByText("Known exploited")).toBeInTheDocument();
    expect(within(section).getByText("Severity:", { exact: false })).toBeInTheDocument();
    expect(within(section).getByText(/We can see IIS, but not which version/)).toBeInTheDocument();
    expect(within(section).getByText("Couldn't check: nmap timed out.")).toBeInTheDocument();
    expect(within(section).getByText("Also reported in this scan's findings: Outdated IIS.")).toBeInTheDocument();
    expect(section.querySelector("script")).toBeNull();
  });

  it("says nothing matched without calling the site safe, and flags unchecked services", () => {
    render(<ScanThreatWatchSection value={{ ...stored, items: [], serviceScanFailed: true }} plan="agency" />);
    expect(screen.getByText(/No published Threat Watch threats matched what this scan saw\. That isn't proof/)).toBeInTheDocument();
    expect(screen.getByText("Couldn't check services")).toBeInTheDocument();
    expect(screen.queryByText(/safe/i)).toBeNull();
  });

  it("says it couldn't check when the snapshot failed", () => {
    render(<ScanThreatWatchSection value={{ ...stored, status: "error", items: [] }} plan="pro" />);
    expect(screen.getByText("Couldn't check this scan against Threat Watch")).toBeInTheDocument();
    expect(screen.getByText(/this isn't a sign that nothing matched/)).toBeInTheDocument();
  });

  it("offers the plan below Pro, and explains a scan from before an upgrade", () => {
    const { unmount } = render(<ScanThreatWatchSection value={stored} plan="basic" />);
    expect(screen.getByText("Threat Watch answers for this site are on Pro")).toBeInTheDocument();
    expect(screen.queryByText("NemesIIS <script>")).toBeNull();
    unmount();
    render(<ScanThreatWatchSection value={{ ...stored, status: "not_on_plan", items: [] }} plan="pro" />);
    expect(screen.getByText(/This scan ran before your plan included Threat Watch answers/)).toBeInTheDocument();
  });

  it("renders nothing for older scans or while Threat Watch is off", () => {
    const { container, rerender } = render(<ScanThreatWatchSection value={undefined} plan="pro" />);
    expect(container).toBeEmptyDOMElement();
    rerender(<ScanThreatWatchSection value={{ ...stored, status: "off", items: [] }} plan="pro" />);
    expect(container).toBeEmptyDOMElement();
  });
});
