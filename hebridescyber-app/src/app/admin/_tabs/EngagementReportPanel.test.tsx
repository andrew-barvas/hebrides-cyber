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

type Check = { must_fix: object[]; worth_a_look: object[] } | { error: string } | null;
let current: { report: ReturnType<typeof report> | null; items: (typeof ITEM)[]; check?: Check };
const CLEAR = { must_fix: [], worth_a_look: [] };
const problem = (text: string, to: string) => ({ rule: "incomplete", text, to, key: `${text} ${to}` });

beforeEach(() => {
  current = { report: null, items: [] };
  apiFetch.mockReset();
  apiFetch.mockImplementation(async (url: string, _token: string, opts?: RequestInit) => {
    if (!opts?.method) return { check: CLEAR, ...current };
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

  describe("the check before publishing", () => {
    const show = (check: Check, status = "draft") => {
      current = { report: report(status), items: [ITEM], check };
      return render(<EngagementReportPanel engagementId={EID} state="reported" token="t" />);
    };

    it("lists both kinds, holds back Publish, and opens the box that needs changing", async () => {
      show({ must_fix: [problem("Why it matters is empty.", `business_impact-${ITEM.id}`)], worth_a_look: [problem("No limits given.", `report-summary-${RID}`)] });
      expect(await screen.findByText("Must fix before publishing (1)")).toBeInTheDocument();
      expect(screen.getByText("Worth a look (1)")).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Publish" })).toBeDisabled();
      const box = screen.getByLabelText("Why it matters");
      expect(box.closest("details")).not.toHaveAttribute("open");
      fireEvent.click(screen.getByRole("link", { name: "Why it matters is empty." }));
      expect(box.closest("details")).toHaveAttribute("open");
      expect(box).toHaveFocus();
    });

    it("lets what is only worth a look be passed", async () => {
      show({ must_fix: [], worth_a_look: [problem("No limits given.", `report-summary-${RID}`)] });
      expect(await screen.findByRole("button", { name: "Publish" })).toBeEnabled();
    });

    it("says it couldn't check, holds back Publish, and can try again without losing what was typed", async () => {
      show({ error: "database down" });
      expect(await screen.findByText(/couldn't be checked/)).toHaveTextContent("database down");
      expect(screen.getByRole("button", { name: "Publish" })).toBeDisabled();
      fireEvent.change(screen.getByLabelText("Executive summary"), { target: { value: "Half written" } });
      current.check = CLEAR;
      fireEvent.click(screen.getByRole("button", { name: "Check again" }));
      expect(await screen.findByText("Nothing to fix.")).toBeInTheDocument();
      expect(screen.getByLabelText("Executive summary")).toHaveValue("Half written");
    });

    it("warns what a published report would need before it could go out again", async () => {
      show({ must_fix: [problem("Why it matters is empty.", `business_impact-${ITEM.id}`)], worth_a_look: [] }, "published");
      expect(await screen.findByText(/If you take it back to draft/)).toBeInTheDocument();
      expect(screen.getByRole("button", { name: "Back to draft" })).toBeEnabled();
    });
  });

  it("shows what the report will say about the scanner results before it is published", async () => {
    current = { report: report("draft"), items: [ITEM], scanner_results: { total: 2, confirmed: 1, ruled_out: { false_alarm: 1, duplicate: 0, not_a_problem: 0, not_reproduced: 0 }, withdrawn: 0, information: 0, open: 0 } } as never;
    render(<EngagementReportPanel engagementId={EID} state="reported" token="tok" />);
    expect(await screen.findByText("We checked 2 scanner results: 1 confirmed, 1 ruled out. Ruled out: 1 false alarm.")).toBeInTheDocument();
  });

  it("says when the two-person check is off", async () => {
    current = { report: report("draft"), items: [ITEM], sign_off: { required: false, blocked: null } } as never;
    render(<EngagementReportPanel engagementId={EID} state="reported" token="t" />);
    expect(await screen.findByText(/two-person check is off, so whoever writes this report can also publish it/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Publish" })).toBeEnabled();
  });

  it("shows when each finding's source scan ran", async () => {
    current = { report: report("draft"), items: [ITEM] };
    render(<EngagementReportPanel engagementId={EID} state="reported" token="t" />);
    expect(await screen.findByText(/found in the scan of 2026-12-02/i)).toBeInTheDocument();
  });
});
