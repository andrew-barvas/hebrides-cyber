import { beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

const { download } = vi.hoisted(() => ({ download: vi.fn() }));
vi.mock("@/lib/downloadFile", () => ({ downloadFile: download }));
import { LastReportSection } from "./LastReportSection";
import { ReportCopies } from "./ReportCopies";

const versions = [
  { version: 2, sha256: "b".repeat(64), published_at: "2026-12-20T10:00:00Z", content_deleted_at: null },
  { version: 1, sha256: "a".repeat(64), published_at: "2026-12-01T10:00:00Z", content_deleted_at: null },
];
beforeEach(() => {
  download.mockReset().mockResolvedValue(true);
});

it("lists each kept copy with its fingerprint, and downloads the one asked for", async () => {
  render(<ReportCopies reportId="r1" token="t" versions={versions} />);
  expect(screen.getByText("a".repeat(64))).toBeInTheDocument();
  fireEvent.click(screen.getByText("Copies we keep (2)"));
  fireEvent.click(screen.getByRole("button", { name: "Download version 1" }));
  await vi.waitFor(() => expect(download).toHaveBeenCalledWith("/api/lookout/report-versions?id=r1&version=1", "t", "lookout-report-v1.json"));
});

it("says when a copy couldn't be downloaded, and shows nothing when none are kept", async () => {
  download.mockResolvedValue(false);
  const { container, rerender } = render(<ReportCopies reportId="r1" token="t" versions={versions} />);
  fireEvent.click(screen.getByText("Copies we keep (2)"));
  fireEvent.click(screen.getByRole("button", { name: "Download version 2" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("couldn't be downloaded");
  rerender(<ReportCopies reportId="r1" token="t" versions={[]} />);
  expect(container).toBeEmptyDOMElement();
});

it("shows what became of last time's findings, and says when it couldn't be looked up", () => {
  const item = { host: "a.test", title: "Old software", severity: "high", outcome: "fixed" as const, fixedOn: "2026-12-10" };
  const { container, rerender } = render(<LastReportSection last={{ ok: true, periodEnd: "2026-11-25", items: [item] }} />);
  expect(screen.getByText("Fixed (10 Dec 2026)")).toBeInTheDocument();
  rerender(<LastReportSection last={{ ok: false }} />);
  expect(screen.getByText(/couldn't look this up/)).toBeInTheDocument();
  rerender(<LastReportSection last={null} />);
  expect(container).toBeEmptyDOMElement();
});
