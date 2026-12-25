import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import EngagementReportPanel from "./EngagementReportPanel";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("../_shared", async (original) => ({ ...(await original<typeof import("../_shared")>()), apiFetch }));

const EID = "11111111-1111-4111-8111-111111111111";
const RID = "22222222-2222-4222-8222-222222222222";
const ITEM = {
  id: "33333333-3333-4333-8333-333333333333",
  host: "a.example",
  check_id: "headers.hsts",
  severity: "medium",
  title: "Missing HSTS",
  included: true,
  priority: 1,
  outcome: "not_tested",
  exploitability_band: null,
  evidence: "No header",
  business_impact: "",
  remediation: "Add it",
  analyst_note: "",
  attack_refs: [],
  retest_status: "not_retested",
  retested_at: null,
  found_at: "2026-12-02T10:00:00Z",
};
const report = (status: string) => ({ id: RID, engagement_id: EID, status, summary: "Summary", published_at: null, acknowledged_at: null });

let current: { report: ReturnType<typeof report> | null; items: (typeof ITEM)[] };

beforeEach(() => {
  current = { report: null, items: [] };
  apiFetch.mockReset();
  apiFetch.mockImplementation(async (url: string, _token: string, opts?: RequestInit) => {
    if (!opts?.method) return current;
    return { report: current.report ?? report("draft") };
  });
});

const bodyOf = (method: string) => {
  const call = apiFetch.mock.calls.find((c) => (c[2] as RequestInit | undefined)?.method === method);
  return call ? { url: call[0] as string, body: JSON.parse(String((call[2] as RequestInit).body)) } : null;
};

describe("EngagementReportPanel", () => {
  it("won't draft before the testing window opens, and says why", async () => {
    render(<EngagementReportPanel engagementId={EID} state="scoped" token="t" />);
    const button = await screen.findByRole("button", { name: "Draft report" });
    expect(button).toBeDisabled();
    expect(screen.getByText(/once the testing window is open/i)).toBeInTheDocument();
  });

  it("drafts a report once testing has started", async () => {
    render(<EngagementReportPanel engagementId={EID} state="reported" token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Draft report" }));
    await waitFor(() => expect(bodyOf("POST")).toEqual({ url: "/api/admin/engagement-reports", body: { engagementId: EID } }));
  });

  it("saves only what changed on an item", async () => {
    current = { report: report("draft"), items: [ITEM] };
    render(<EngagementReportPanel engagementId={EID} state="reported" token="t" />);
    fireEvent.change(await screen.findByLabelText("Outcome"), { target: { value: "confirmed" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(bodyOf("PATCH")).toEqual({ url: `/api/admin/engagement-reports/${RID}`, body: { items: [{ id: ITEM.id, outcome: "confirmed" }] } }));
  });

  it("offers publish on a draft and back to draft once published", async () => {
    current = { report: report("draft"), items: [ITEM] };
    const { unmount } = render(<EngagementReportPanel engagementId={EID} state="reported" token="t" />);
    expect(await screen.findByRole("button", { name: "Publish" })).toBeInTheDocument();
    unmount();
    current = { report: report("published"), items: [ITEM] };
    render(<EngagementReportPanel engagementId={EID} state="reported" token="t" />);
    expect(await screen.findByRole("button", { name: "Back to draft" })).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Rebuild draft" })).not.toBeInTheDocument();
  });

  it("asks before rebuilding a draft", async () => {
    current = { report: report("draft"), items: [ITEM] };
    render(<EngagementReportPanel engagementId={EID} state="reported" token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: "Rebuild draft" }));
    expect(bodyOf("POST")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Yes, rebuild" }));
    await waitFor(() => expect(bodyOf("POST")).toEqual({ url: "/api/admin/engagement-reports", body: { engagementId: EID, replace: true } }));
  });

  it("lets the analyst reorder a finding", async () => {
    current = { report: report("draft"), items: [ITEM] };
    render(<EngagementReportPanel engagementId={EID} state="reported" token="t" />);
    fireEvent.change(await screen.findByLabelText("Priority"), { target: { value: "3" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(bodyOf("PATCH")?.body).toEqual({ items: [{ id: ITEM.id, priority: 3 }] }));
  });

  it("downloads the PDF preview rather than opening a pop-up a browser may block", async () => {
    current = { report: report("draft"), items: [ITEM] };
    const fetchMock = vi.fn(async () => new Response("%PDF", { status: 200, headers: { "Content-Disposition": 'attachment; filename="draft-security-testing-report-eng-1.pdf"' } }));
    const open = vi.fn();
    const createObjectURL = vi.fn(() => "blob:preview");
    vi.stubGlobal("fetch", fetchMock);
    vi.stubGlobal("open", open);
    Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    try {
      render(<EngagementReportPanel engagementId={EID} state="reported" token="t" />);
      fireEvent.click(await screen.findByRole("button", { name: "Preview PDF" }));
      await waitFor(() => expect(click).toHaveBeenCalled());
      expect(fetchMock).toHaveBeenCalledWith(`/api/admin/engagement-report-pdf?id=${RID}`, { headers: { Authorization: "Bearer t" } });
      expect(open).not.toHaveBeenCalled();
    } finally {
      click.mockRestore();
      vi.unstubAllGlobals();
    }
  });

  it("sends the version that was read when publishing, and says why it can't be published", async () => {
    current = { report: { ...report("draft"), updated_at: "2026-12-20T10:00:00Z" } as never, items: [ITEM], sign_off: { required: true, blocked: "yours" } } as never;
    const { unmount } = render(<EngagementReportPanel engagementId={EID} state="reported" token="t" />);
    expect(await screen.findByRole("button", { name: /Publish/ })).toBeDisabled();
    expect(screen.getByText(/someone else has to publish it/)).toBeInTheDocument();
    unmount();
    current = { ...current, sign_off: { required: true, blocked: null } } as never;
    render(<EngagementReportPanel engagementId={EID} state="reported" token="t" />);
    fireEvent.click(await screen.findByRole("button", { name: /Publish/ }));
    await waitFor(() => expect(bodyOf("PATCH")?.body).toEqual({ status: "published", seen_updated_at: "2026-12-20T10:00:00Z" }));
  });

  it("shows when each finding's source scan ran", async () => {
    current = { report: report("draft"), items: [ITEM] };
    render(<EngagementReportPanel engagementId={EID} state="reported" token="t" />);
    expect(await screen.findByText(/found in the scan of 2026-12-02/i)).toBeInTheDocument();
  });
});
