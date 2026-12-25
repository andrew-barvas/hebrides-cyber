import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { fullCoverage } from "@/lib/engagementCoverage";
import { summariseDefence } from "@/lib/engagementDefence";
import EngagementProgressPanel from "./EngagementProgressPanel";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("../_shared", async (original) => ({ ...(await original<typeof import("../_shared")>()), apiFetch }));

const FINDING = { id: "f1", source: "scan", host: "a.example", check_id: "x", area: null, severity: "high", cvss_vector: null, title: "Old software", evidence: "", business_impact: "", remediation: "", attack_refs: [], status: "draft", withdrawn_reason: null, scan_id: null, found_at: "2026-12-02T09:00:00Z", confirmed_at: null, updated_at: "1" };
const ENTRY = { id: "a1", host: "a.example", area: null, kind: "automated", description: "Automated checks", source_ip: null, started_at: "2026-12-02T09:00:00Z", ended_at: null, shared_at: null, response: null, noticed_at: null, response_note: "", responded_at: null };
let findings: object[];

beforeEach(() => {
  findings = [FINDING];
  apiFetch.mockReset().mockImplementation(async (_url: string, _token: string, init?: RequestInit) => (init ? { added: 1, shared: 1 } : { coverage: fullCoverage([]), lists: ["web"], findings, activity: [ENTRY], defence: summariseDefence([]) }));
});

const show = (state: "in_window" | "scoped" = "in_window") => render(<EngagementProgressPanel engagementId="e1" state={state} hosts={["a.example"]} token="t" />);
const sent = () => {
  const call = apiFetch.mock.calls.find((c) => c[2]);
  return call ? JSON.parse(String((call[2] as RequestInit).body)) : null;
};

describe("EngagementProgressPanel", () => {
  it("saves only the areas that changed", async () => {
    show();
    fireEvent.change(await screen.findByLabelText("Sign-in status"), { target: { value: "done" } });
    fireEvent.click(screen.getByRole("button", { name: "Save test areas" }));
    await waitFor(() => expect(sent()).toEqual({ engagementId: "e1", action: "coverage", areas: [{ area: "ATHN", status: "done", note: "" }] }));
  });

  it("turns a list of areas on, and always keeps one", async () => {
    show();
    expect(await screen.findByLabelText("Web application")).toBeDisabled();
    fireEvent.click(screen.getByLabelText("API"));
    await waitFor(() => expect(sent()).toEqual({ engagementId: "e1", action: "coverage_lists", lists: ["web", "api"] }));
  });

  it("won't change the lists over unsaved areas", async () => {
    show();
    fireEvent.change(await screen.findByLabelText("Sign-in status"), { target: { value: "done" } });
    expect(screen.getByLabelText("API")).toBeDisabled();
    expect(screen.getByText(/Save the test areas below/)).toBeInTheDocument();
  });

  it("confirms a finding together with any unsaved edit", async () => {
    show();
    fireEvent.click(await screen.findByText(/Old software/));
    fireEvent.change(screen.getByLabelText("Title"), { target: { value: "Out-of-date software" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm and show the customer" }));
    await waitFor(() => expect(sent()).toMatchObject({ action: "edit_finding", findingId: "f1", status: "confirmed", changes: { title: "Out-of-date software", area: null, cvssVector: null } }));
    expect(sent().changes).not.toHaveProperty("host");
  });

  it("withdraws a confirmed finding only with a reason", async () => {
    findings = [{ ...FINDING, status: "confirmed" }];
    show();
    fireEvent.click(await screen.findByText(/Old software/));
    expect(screen.getByRole("button", { name: "Withdraw" })).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/Reason to withdraw/), { target: { value: "Not real" } });
    fireEvent.click(screen.getByRole("button", { name: "Withdraw" }));
    await waitFor(() => expect(sent()).toMatchObject({ status: "withdrawn", withdrawnReason: "Not real" }));
  });

  it("adds a finding by hand, showing the CVSS score as it is typed", async () => {
    findings = [];
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Add a finding by hand" }));
    const add = screen.getByRole("button", { name: "Add as draft" });
    fireEvent.change(screen.getByLabelText("System"), { target: { value: "a.example" } });
    fireEvent.change(screen.getByLabelText("Title"), { target: { value: "Weak lock-out" } });
    fireEvent.change(screen.getByLabelText(/CVSS/), { target: { value: "CVSS:3.1/AV:N" } });
    expect(add).toBeDisabled();
    fireEvent.change(screen.getByLabelText(/CVSS/), { target: { value: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } });
    expect(screen.getByText("Base score 9.8 (critical)")).toBeInTheDocument();
    fireEvent.click(add);
    await waitFor(() => expect(sent()).toMatchObject({ action: "add_finding", finding: { host: "a.example", title: "Weak lock-out", severity: "medium" } }));
  });

  it("shares every unshared log entry", async () => {
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Share 1 with the customer" }));
    await waitFor(() => expect(sent()).toMatchObject({ action: "share_activity", activityIds: ["a1"] }));
  });

  it("locks findings and the log before testing starts, but not the areas", async () => {
    show("scoped");
    expect(await screen.findByRole("button", { name: "Bring in scan findings" })).toBeDisabled();
    expect(screen.getByRole("button", { name: "Bring in scans" })).toBeDisabled();
    expect(screen.getByLabelText("Sign-in status")).toBeEnabled();
  });

  it("shows why something was refused", async () => {
    show();
    const button = await screen.findByRole("button", { name: "Bring in scans" });
    apiFetch.mockRejectedValueOnce(new Error("This engagement is closed"));
    fireEvent.click(button);
    expect(within(await screen.findByRole("alert").catch(() => document.body)).getByText("This engagement is closed")).toBeInTheDocument();
  });
});
