import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { fullCoverage, type CoverageRow } from "@/lib/engagementCoverage";
import EngagementChecklist from "./EngagementChecklist";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("../_shared", async (original) => ({ ...(await original<typeof import("../_shared")>()), apiFetch }));

let tests: object[];
const stored = (test_id: string, status: string, over: object = {}) => ({ test_id, status, reason: "", note: "", updated_at: "2026-12-02T09:00:00Z", updated_by: "ann@example.test", ...over });

beforeEach(() => {
  tests = [];
  apiFetch.mockReset().mockImplementation(async (_url: string, _token: string, init?: RequestInit) => (init ? { ok: true } : { tests }));
});

const show = (...rows: CoverageRow[]) => render(<EngagementChecklist engagementId="e1" token="t" coverage={fullCoverage(rows)} />);
const sent = () => {
  const call = apiFetch.mock.calls.find((c) => c[2]);
  return call ? JSON.parse(String((call[2] as RequestInit).body)) : null;
};
/** Opens an area, and looks only inside it. */
const area = async (name: string) => {
  const heading = (await screen.findByText(name)).closest("button")!;
  if (heading.getAttribute("aria-expanded") === "false") fireEvent.click(heading);
  return within(heading.parentElement!);
};
const SIGN_OUT = "Session ends after sign-out";

describe("EngagementChecklist", () => {
  it("lists each area's tests with the published reference, and who set the last result", async () => {
    tests = [stored("WSTG-SESS-06", "passed", { note: "Tried twice" })];
    show();
    const sessions = await area("Sessions");
    expect(sessions.getByText(/1 of 9 have a result/)).toBeInTheDocument();
    expect(sessions.getByText(SIGN_OUT)).toBeInTheDocument();
    expect(sessions.getByText(/WSTG-SESS-06/)).toBeInTheDocument();
    expect(sessions.getByText(/ann@example\.test/)).toBeInTheDocument();
    expect(sessions.getByLabelText(`${SIGN_OUT} note`)).toHaveValue("Tried twice");
  });

  it("saves only what changed, once a test left out says why", async () => {
    show();
    await area("Sessions");
    fireEvent.change(screen.getByLabelText(`${SIGN_OUT} result`), { target: { value: "not_tested" } });
    const save = screen.getByRole("button", { name: "Save 1 change" });
    expect(save).toBeDisabled();
    fireEvent.change(screen.getByLabelText(`${SIGN_OUT} reason`), { target: { value: "No test account" } });
    fireEvent.click(save);
    await waitFor(() => expect(sent()).toEqual({ engagementId: "e1", tests: [{ id: "WSTG-SESS-06", status: "not_tested", reason: "No test account", note: "" }] }));
    expect(await screen.findByText("Checklist saved.")).toBeInTheDocument();
  });

  it("sets several at once, keeping the notes they have", async () => {
    tests = [stored("WSTG-ERRH-01", "not_started", { note: "keep" })];
    show();
    const errors = await area("Error handling");
    fireEvent.click(errors.getByLabelText("Select every test shown in Error handling"));
    fireEvent.change(screen.getByLabelText("Result for the selected tests"), { target: { value: "not_applicable" } });
    const set = screen.getByRole("button", { name: "Set 2 tests" });
    expect(set).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Reason for the selected tests"), { target: { value: "No errors to see" } });
    fireEvent.click(set);
    fireEvent.click(screen.getByRole("button", { name: "Save 2 changes" }));
    await waitFor(() =>
      expect(sent().tests).toEqual([
        { id: "WSTG-ERRH-01", status: "not_applicable", reason: "No errors to see", note: "keep" },
        { id: "WSTG-ERRH-02", status: "not_applicable", reason: "No errors to see", note: "" },
      ]),
    );
  });

  it("shows only what's left, without tests that have a result or areas that don't apply", async () => {
    tests = [stored("WSTG-SESS-06", "passed")];
    show({ area: "CRYP", status: "not_applicable", note: "None" });
    await area("Sessions");
    expect(screen.getByText("Encryption")).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText("Show only what's left"));
    expect(screen.queryByText(SIGN_OUT)).not.toBeInTheDocument();
    expect(screen.getByText("Session ends after a period without use")).toBeInTheDocument();
    expect(screen.queryByText("Encryption")).not.toBeInTheDocument();
    // Being worked on isn't being finished: it stays until it is saved.
    fireEvent.change(screen.getByLabelText("Session ends after a period without use result"), { target: { value: "passed" } });
    expect(screen.getByText("Session ends after a period without use")).toBeInTheDocument();
  });

  it("sets nothing that is hidden from view", async () => {
    tests = [stored("WSTG-ERRH-01", "passed")];
    show();
    fireEvent.click((await area("Error handling")).getByLabelText("Select every test shown in Error handling"));
    expect(screen.getByRole("button", { name: "Set 2 tests" })).toBeInTheDocument();
    fireEvent.click(screen.getByLabelText("Show only what's left"));
    expect(screen.getByRole("button", { name: "Set 1 test" })).toBeInTheDocument();
  });

  it("says when it couldn't be read, rather than showing nothing recorded", async () => {
    apiFetch.mockRejectedValue(new Error("down"));
    show();
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load the checklist: down");
    expect(screen.queryByText("Sessions")).not.toBeInTheDocument();
  });

  it("keeps what was typed when saving fails", async () => {
    show();
    await area("Sessions");
    fireEvent.change(screen.getByLabelText(`${SIGN_OUT} result`), { target: { value: "passed" } });
    apiFetch.mockRejectedValue(new Error("The report is published."));
    fireEvent.click(screen.getByRole("button", { name: "Save 1 change" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The report is published.");
    expect(screen.getByLabelText(`${SIGN_OUT} result`)).toHaveValue("passed");
  });

  it("doesn't claim a save failed when only reading it back did", async () => {
    show();
    await area("Sessions");
    fireEvent.change(screen.getByLabelText(`${SIGN_OUT} result`), { target: { value: "passed" } });
    apiFetch.mockImplementation(async (_url: string, _token: string, init?: RequestInit) => {
      if (!init) throw new Error("down");
      return { ok: true };
    });
    fireEvent.click(screen.getByRole("button", { name: "Save 1 change" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Saved, but the checklist couldn't be loaded again: down");
    expect(screen.getByLabelText(`${SIGN_OUT} result`)).toHaveValue("passed");
  });
});
