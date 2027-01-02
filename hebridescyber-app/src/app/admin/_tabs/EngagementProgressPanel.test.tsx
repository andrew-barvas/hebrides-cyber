import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { fullCoverage } from "@/lib/engagementCoverage";
import { summariseDefence } from "@/lib/engagementDefence";
import EngagementProgressPanel from "./EngagementProgressPanel";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("../_shared", async (original) => ({ ...(await original<typeof import("../_shared")>()), apiFetch }));

const FINDING = { id: "f1", source: "scan", host: "a.example", check_id: "x", area: null, severity: "high", cvss_vector: null, title: "Old software", evidence: "", business_impact: "", remediation: "", attack_refs: [], status: "draft", withdrawn_reason: null, scan_id: null, found_at: "2026-12-02T09:00:00Z", confirmed_at: null, updated_at: "1" };
const ENTRY = { id: "a1", host: "a.example", area: null, kind: "automated", description: "Automated checks", source_ip: null, started_at: "2026-12-02T09:00:00Z", ended_at: null, shared_at: null, response: null, noticed_at: null, response_note: "", responded_at: null };
const READY = [{ id: "ready:sql", title: "Database queries can be changed", severity: "critical", area: "INPV", cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", business_impact: "Data could be read.", remediation: "Use fixed queries." }];
const ENTRY_KEPT = { id: "l1", title: "Weak lock-out", severity: "low", area: "ATHN", cvss_vector: null, business_impact: "Guessing works.", remediation: "Lock it." };
let findings: object[];
let library: object[];

beforeEach(() => {
  findings = [FINDING];
  library = [ENTRY_KEPT];
  apiFetch.mockReset().mockImplementation(async (url: string, _token: string, init?: RequestInit) => (init ? { added: 1, shared: 1 } : url === "/api/admin/finding-library" ? { entries: library, ready: READY } : url.startsWith("/api/admin/engagement-checklist") ? { tests: [] } : { coverage: fullCoverage([]), lists: ["web"], findings, activity: [ENTRY], defence: summariseDefence([]) }));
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

  it("fills a new finding from the library, keeping the system and evidence", async () => {
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Add a finding by hand" }));
    fireEvent.change(screen.getByLabelText("System"), { target: { value: "a.example" } });
    fireEvent.change(document.getElementById("new-finding-evidence")!, { target: { value: "Seen it" } });
    fireEvent.change(document.getElementById("new-finding-library")!, { target: { value: "l1" } });
    fireEvent.click(screen.getByRole("button", { name: "Add as draft" }));
    await waitFor(() => expect(sent()).toEqual({ engagementId: "e1", action: "add_finding", finding: { host: "a.example", title: "Weak lock-out", severity: "low", area: "ATHN", cvssVector: null, cves: [], evidence: "Seen it", businessImpact: "Guessing works.", remediation: "Lock it." } }));
  });

  it("offers ready-made wording apart from our own, which can't be deleted", async () => {
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Add a finding by hand" }));
    const picker = document.getElementById("new-finding-library")!;
    expect([...picker.querySelectorAll("optgroup")].map((g) => [g.label, g.textContent])).toEqual([["Saved by us", "[low] Weak lock-out"], ["Ready-made", "[critical] Database queries can be changed"]]);
    expect(screen.queryByRole("button", { name: /Delete Database queries/ })).toBeNull();
    expect(screen.queryByText(/a starting point/)).toBeNull();
    fireEvent.change(picker, { target: { value: "ready:sql" } });
    expect(document.getElementById("new-finding-title")).toHaveValue("Database queries can be changed");
    expect(screen.getByText(/a starting point/)).toBeInTheDocument();
    expect(screen.getByText("CVSS 3.1 base score 9.8 (critical)")).toBeInTheDocument();
  });

  it("offers ready-made wording when nothing has been saved yet", async () => {
    library = [];
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Add a finding by hand" }));
    expect(document.getElementById("new-finding-library")).toHaveTextContent("[critical] Database queries can be changed");
    expect(screen.queryByText(/Finding library \(/)).toBeNull();
  });

  it("saves wording to the library with the customer taken out, once someone has read it", async () => {
    findings = [{ ...FINDING, evidence: "secret detail", remediation: "Update https://a.example/x" }];
    show();
    fireEvent.click(await screen.findByText(/Old software/));
    fireEvent.click(screen.getByRole("button", { name: "Save wording to the library" }));
    // Opening it loads a file first, which can take over a second on a busy machine.
    const save = await screen.findByRole("button", { name: "Save to the library" }, { timeout: 4000 });
    expect(screen.getByDisplayValue("Update [the system]")).toBeInTheDocument();
    expect(save).toBeDisabled();
    fireEvent.click(screen.getByLabelText(/names no customer/));
    fireEvent.click(save);
    await waitFor(() => expect(sent()).toMatchObject({ action: "save", engagementId: "e1", entry: { title: "Old software", remediation: "Update [the system]" } }));
    expect(JSON.stringify(sent())).not.toContain("secret detail");
  });

  it("deletes a library entry, and still works when the library can't be read", async () => {
    const { unmount } = show();
    fireEvent.click(await screen.findByRole("button", { name: "Delete Weak lock-out from the library" }));
    await waitFor(() => expect(sent()).toEqual({ action: "delete", id: "l1" }));
    unmount();
    const before = apiFetch.getMockImplementation()!;
    apiFetch.mockImplementation(async (url: string, ...rest: unknown[]) => {
      if (url === "/api/admin/finding-library") throw new Error("down");
      return before(url, ...rest);
    });
    show();
    expect(await screen.findByText(/library couldn't be loaded/i)).toBeInTheDocument();
    expect(screen.getByText(/Old software/)).toBeInTheDocument();
  });

  it("marks a finding that came from another tool", async () => {
    findings = [{ ...FINDING, source: "import", check_id: "import:nessus:1" }];
    show();
    expect(await screen.findByText(/from Nessus/)).toBeInTheDocument();
  });

  it("shows a ruled-out finding as settled: it can be reopened, not edited or confirmed", async () => {
    findings = [{ ...FINDING, status: "ruled_out", rule_out: { stage: "done", reason: "false_alarm", note: "Checked", at: null, mine: true, suggestedBy: null, by: "me@example.test", agreedBy: null } }];
    show();
    fireEvent.click(await screen.findByText(/Old software/));
    expect(screen.getByText(/· Ruled out/)).toBeInTheDocument();
    expect(screen.getByLabelText("Title")).toBeDisabled();
    for (const name of [/Confirm/, "Save"]) expect(screen.queryByRole("button", { name })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Reopen it" }));
    await waitFor(() => expect(sent()).toEqual({ engagementId: "e1", action: "reopen_finding", findingId: "f1" }));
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
    expect(screen.getByText("CVSS 3.1 base score 9.8 (critical)")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText(/CVSS/), { target: { value: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" } });
    expect(screen.getByText("CVSS 4.0 base score 9.3 (critical)")).toBeInTheDocument();
    expect(add).toBeEnabled();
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
