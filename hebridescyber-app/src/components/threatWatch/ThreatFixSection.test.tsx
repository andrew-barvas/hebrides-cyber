import { describe, expect, it } from "vitest";
import { render, screen, within } from "@testing-library/react";
import { FIX_UNREADABLE } from "@/lib/threatWatch/fixEvidence";
import type { ReportAsset, ThreatReportItem } from "@/lib/threatWatch/tracker";
import { ThreatFixSection } from "./ThreatFixSection";

const asset = (n: number, timeline: Partial<ReportAsset["timeline"]> = {}, over: Partial<ReportAsset> = {}): ReportAsset => ({
  exposureId: `e${n}`,
  label: `host-${n}.example.test`,
  kindLabel: "Website",
  verdict: "exposed",
  status: "open",
  statusLabel: "Open",
  dueAt: null,
  acceptedUntil: null,
  checkFailingSince: null, lastCheckedAt: "2026-12-20T06:00:00Z",
  timeline: {
    openedAt: "2026-12-10T09:00:00Z",
    alertedAt: "2026-12-10T10:00:00Z",
    firstAlertedAt: "2026-12-10T10:00:00Z",
    patchedAt: null,
    verifiedAt: null,
    state: "open",
    within14: "pending",
    timeToFixMs: null,
    ...timeline,
  },
  ...over,
});

const threat = (assets: ReportAsset[], over: Partial<ThreatReportItem> = {}): ThreatReportItem => ({
  threatId: "t1",
  slug: "nemesiis",
  name: "NemesIIS",
  severity: "critical",
  cves: ["CVE-2026-142748"],
  dates: { disclosedAt: "2026-12-08", kevDateAdded: "2026-12-09", publishedAt: "2026-12-10T09:00:00Z" },
  metrics: { total: assets.length, fixed: 1, within14: 1, late: 0, patchedUnconfirmed: 0, accepted: 1, notAffected: 0, gone: 0, open: 0, timeToAlertMs: 0, firstAlertedAt: null, medianTimeToFixMs: null },
  assets,
  ...over,
});

describe("ThreatFixSection", () => {
  it("leaves the section out when there is nothing to report", () => {
    for (const report of [undefined, null, { ok: true as const, threats: [] }]) {
      const { container, unmount } = render(<ThreatFixSection report={report} />);
      expect(container).toBeEmptyDOMElement();
      unmount();
    }
  });

  it("says the record couldn't be read, rather than showing nothing", () => {
    render(<ThreatFixSection report={{ ok: false }} />);
    expect(screen.getByRole("region", { name: "Major threats and how they were fixed" })).toHaveTextContent(FIX_UNREADABLE);
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("shows a confirmed fix and an accepted risk as different things", () => {
    const fixed = asset(1, { state: "fixed", patchedAt: "2026-12-11T09:00:00Z", verifiedAt: "2026-12-12T09:00:00Z", within14: "yes" });
    const accepted = asset(2, { state: "accepted" }, { acceptedUntil: "2027-01-31T00:00:00Z" });
    render(<ThreatFixSection report={{ ok: true, threats: [threat([fixed, accepted])] }} />);

    expect(screen.getByRole("heading", { level: 3 })).toHaveTextContent("NemesIIS (CVE-2026-142748)");
    expect(screen.getByText(/1 of 2 assets confirmed fixed, 1 within 14 days; 1 with the risk accepted, not fixed/)).toBeInTheDocument();
    const [, first, second] = within(screen.getByRole("table")).getAllByRole("row");
    expect(first).toHaveTextContent("host-1.example.test");
    expect(first).toHaveTextContent("2026-12-12");
    expect(second).toHaveTextContent("(until 2027-01-31)");
    expect(within(second).getAllByRole("cell")[3]).toHaveTextContent("-");
    expect(screen.queryByText(/listed in Threat Watch\./)).toBeNull();
  });

  it("counts the assets it doesn't list", () => {
    render(<ThreatFixSection report={{ ok: true, threats: [threat(Array.from({ length: 27 }, (_, i) => asset(i)))] }} />);
    expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(26);
    expect(screen.getByText("And 2 more assets, listed in Threat Watch.")).toBeInTheDocument();
  });
});
