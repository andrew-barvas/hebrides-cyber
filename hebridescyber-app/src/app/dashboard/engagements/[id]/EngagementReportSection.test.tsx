import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import EngagementReportSection from "./EngagementReportSection";

const EID = "e1000000-0000-4000-8000-000000000001";
const REPORT = { id: "r1", status: "published", summary: "Two issues need attention.\n\nFix the first this week.", published_at: "2026-12-10T10:00:00Z", acknowledged_at: null as string | null };
const ITEMS = [
  { id: "i1", host: "shop.example.com", severity: "high", title: "Outdated server software", priority: 1, outcome: "confirmed", retest_status: "fixed", business_impact: "Attackers could take the site down." },
  { id: "i2", host: "shop.example.com", severity: "low", title: "Missing security header", priority: 2, outcome: "not_tested", retest_status: "not_retested", business_impact: "" },
];

const fetchMock = vi.fn();

function reply(status: number, json: unknown) {
  return Promise.resolve(new Response(JSON.stringify(json), { status, headers: { "Content-Type": "application/json" } }));
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

/** The report as given, and one kept copy, unless a test says otherwise. */
const COPY = { version: 1, sha256: "a".repeat(64), published_at: "2026-12-10T10:00:00Z", content_deleted_at: null as string | null };
const published = (versions: object[] = []) => (url: string) => (url.includes("/report-versions") ? reply(200, { versions }) : reply(200, { report: REPORT, items: ITEMS }));

describe("EngagementReportSection", () => {
  it("shows nothing until a report is published", async () => {
    fetchMock.mockImplementation(() => reply(404, { error: "Report not found" }));
    const { container } = render(<EngagementReportSection engagementId={EID} accessToken="tok" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });

  it("shows the published report with its summary, counts and findings", async () => {
    fetchMock.mockImplementation(published());
    render(<EngagementReportSection engagementId={EID} accessToken="tok" />);
    expect(await screen.findByRole("heading", { name: "Your security testing report" })).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith(`/api/engagements/${EID}/report`, expect.objectContaining({ headers: { Authorization: "Bearer tok" } }));
    expect(screen.getByText("Fix the first this week.")).toBeInTheDocument();
    expect(screen.getByText("1 high · 1 low")).toBeInTheDocument();
    expect(screen.getByText("Outdated server software")).toBeInTheDocument();
    expect(screen.getByText(/Confirmed · Fixed \(verified\)/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Download PDF" })).toBeInTheDocument();
  });

  it("says what became of the scanner results, when the report was published with that", async () => {
    const scanner_results = { total: 3, confirmed: 1, ruled_out: { false_alarm: 2, duplicate: 0, not_a_problem: 0, not_reproduced: 0 }, withdrawn: 0, information: 0, open: 0 };
    fetchMock.mockImplementation((url: string) => (url.includes("/report-versions") ? reply(200, { versions: [] }) : reply(200, { report: { ...REPORT, scanner_results }, items: ITEMS })));
    render(<EngagementReportSection engagementId={EID} accessToken="tok" />);
    expect(await screen.findByText("We checked 3 scanner results: 1 confirmed, 2 ruled out. Ruled out: 2 false alarms.")).toBeInTheDocument();
  });

  it("lists a finding's related controls, and says what they aren't", async () => {
    const control_refs = [{ framework: "iso-27001", framework_name: "ISO 27001", control: "A.9 – Access Control" }];
    fetchMock.mockImplementation((url: string) => (url.includes("/report-versions") ? reply(200, { versions: [] }) : reply(200, { report: REPORT, items: [{ ...ITEMS[0], control_refs }, ITEMS[1]] })));
    render(<EngagementReportSection engagementId={EID} accessToken="tok" />);
    expect(await screen.findAllByText("Related controls (1)")).toHaveLength(1);
    expect(screen.getByText("A.9 – Access Control")).toBeInTheDocument();
    expect(screen.getByText("Related controls, not an assessment against them.")).toBeInTheDocument();
  });

  it("offers a finding's screenshots, from this engagement", async () => {
    const shot = { id: "s1", caption: "The order page", sha256: "a".repeat(64), width: 800, height: 600, created_at: "2026-12-04T00:00:00Z", deleted_at: null };
    fetchMock.mockImplementation((url: string) => (url.includes("/report-versions") ? reply(200, { versions: [] }) : url.includes("/screenshots") ? reply(500, {}) : reply(200, { report: REPORT, items: [{ ...ITEMS[0], screenshots: [shot] }, ITEMS[1]] })));
    render(<EngagementReportSection engagementId={EID} accessToken="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "Show screenshot: The order page" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalledWith(`/api/engagements/${EID}/screenshots?screenshot=s1`, { headers: { Authorization: "Bearer tok" } }));
  });

  it("says what later scans saw of a fixed finding, and when that isn't known", async () => {
    const answer = (w: unknown) => (url: string) => (url.includes("/report-versions") ? reply(200, { versions: [] }) : reply(200, { report: REPORT, items: ITEMS, returned: w }));
    const show = (w: unknown) => {
      fetchMock.mockImplementation(answer(w));
      return render(<EngagementReportSection engagementId={EID} accessToken="tok" />);
    };
    const page = show({ i1: { at: "2027-01-05T00:00:00Z", seenAt: "2027-01-06T00:00:00Z" } });
    expect(await screen.findByText(/first on 5 January 2027/)).toBeInTheDocument();
    page.unmount();
    show(null);
    expect(await screen.findByText(/couldn't check whether later scans/)).toBeInTheDocument();
  });

  it.each([
    [{ state: "not_seen", at: "2027-01-06T00:00:00Z" }, /last looked for this on 6 January 2027, and didn't see it/],
    [{ state: "not_looked", at: null }, /can't be sure that any of your scans/],
    [{ state: "unwatched", at: null }, /regular scans can't look for this one/],
    [{ state: "still_reported", at: null }, /doesn't mean the fix failed/],
    [{ state: "set_aside", at: null }, /already decided what to do about it/],
    [null, /couldn't check which fixed findings/],
  ])("says where a fixed finding stands: %j", async (state, words) => {
    fetchMock.mockImplementation((url: string) => (url.endsWith("/watch") ? (state ? reply(200, { watch: { i1: state } }) : reply(500, {})) : url.includes("/report-versions") ? reply(200, { versions: [] }) : reply(200, { report: REPORT, items: ITEMS, returned: {} })));
    render(<EngagementReportSection engagementId={EID} accessToken="tok" />);
    expect(await screen.findByText(words)).toBeInTheDocument();
  });

  it("offers the report as data, and says so when it can't be made", async () => {
    fetchMock.mockImplementation((url: string) => (url.endsWith("/report-json") ? reply(500, {}) : published()(url)));
    render(<EngagementReportSection engagementId={EID} accessToken="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "Download data (JSON)" }));
    expect(await screen.findByText("The data file couldn't be produced. Try again in a minute.")).toBeInTheDocument();
  });

  it("offers the shorter version for a board", async () => {
    fetchMock.mockImplementation((url: string) => (url.includes("/report-pdf") ? reply(500, {}) : published()(url)));
    render(<EngagementReportSection engagementId={EID} accessToken="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "Board summary (PDF)" }));
    expect(await screen.findByText("The PDF couldn't be produced. Try again in a minute.")).toBeInTheDocument();
    expect(fetchMock.mock.calls.map((c) => c[0])).toContain(`/api/engagements/${EID}/report-pdf?version=board`);
  });

  it("records that the customer has read it", async () => {
    fetchMock.mockImplementation((url: string, init?: RequestInit) =>
      init?.method === "POST" ? reply(200, { report: { ...REPORT, status: "acknowledged", acknowledged_at: "2026-12-11T09:00:00Z" } }) : published()(url),
    );
    render(<EngagementReportSection engagementId={EID} accessToken="tok" />);
    fireEvent.click(await screen.findByRole("button", { name: "I've read this report" }));
    expect(await screen.findByText("You confirmed you've read this report on 2026-12-11.")).toBeInTheDocument();
    const post = fetchMock.mock.calls.find((c) => (c[1] as RequestInit | undefined)?.method === "POST")!;
    expect(JSON.parse(String((post[1] as RequestInit).body))).toEqual({ action: "acknowledge" });
    expect(screen.queryByRole("button", { name: "I've read this report" })).not.toBeInTheDocument();
  });

  it("says plainly when the report couldn't be loaded", async () => {
    fetchMock.mockImplementation(() => reply(500, { error: "Something went wrong" }));
    render(<EngagementReportSection engagementId={EID} accessToken="tok" />);
    expect(await screen.findByText("Your report couldn't be loaded. Refresh to try again.")).toBeInTheDocument();
  });

  it("lists each copy we keep with its fingerprint, and says when a file has gone", async () => {
    fetchMock.mockImplementation(published([{ ...COPY, version: 2, sha256: "c".repeat(64) }, { ...COPY, content_deleted_at: "2027-01-20T00:00:00Z" }]));
    render(<EngagementReportSection engagementId={EID} accessToken="tok" />);
    expect(await screen.findByText("Copies we keep (2)")).toBeInTheDocument();
    expect(screen.getByText("c".repeat(64))).toBeInTheDocument();
    expect(screen.getByText("File deleted 2027-01-20")).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Download version 1" })).not.toBeInTheDocument();
    fetchMock.mockImplementation(() => reply(500, {}));
    fireEvent.click(screen.getByRole("button", { name: "Download version 2" }));
    expect(await screen.findByText("That copy couldn't be downloaded. Try again in a minute.")).toBeInTheDocument();
    expect(fetchMock).toHaveBeenLastCalledWith(`/api/engagements/${EID}/report-versions?version=2`, expect.anything());
  });

  it("says when the copies couldn't be loaded, and still shows the report", async () => {
    fetchMock.mockImplementation((url: string) => (url.includes("/report-versions") ? reply(500, {}) : published()(url)));
    render(<EngagementReportSection engagementId={EID} accessToken="tok" />);
    expect(await screen.findByText(/The copies we keep couldn't be loaded/)).toBeInTheDocument();
    expect(screen.getByText("Outdated server software")).toBeInTheDocument();
  });
});
