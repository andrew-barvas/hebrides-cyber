import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { FixDates } from "./FixDates";

const offer = (over: object = {}) => ({ id: "p1", dueOn: "2030-01-10", note: "", fromTeam: true, offeredAt: "2026-12-20T09:00:00Z", agreedAt: null, ...over });
const finding = (over: object = {}) => ({ id: "f1", host: "a.example", title: "Weak login", severity: "high", fixed: false, agreed: null, open: null, workDue: null, history: [], ...over });
let findings: unknown[];
let answer: { ok: boolean; body: unknown };
const fetchMock = vi.fn();
beforeEach(() => {
  answer = { ok: true, body: {} };
  fetchMock.mockReset().mockImplementation(async (_u: string, init?: { method?: string }) => (init?.method === "POST" ? { ok: answer.ok, json: async () => answer.body } : { ok: true, json: async () => ({ findings }) }));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});
const posted = () => fetchMock.mock.calls.filter((c) => c[1]?.method === "POST").map((c) => JSON.parse(c[1].body));
const show = (asTeam = false) => render(<FixDates engagementId="e1" accessToken="t" asTeam={asTeam} />);

describe("FixDates", () => {
  it("lets the customer agree to the team's date, and not to their own", async () => {
    findings = [finding({ open: offer(), history: [offer()] })];
    const { unmount } = show();
    fireEvent.click(await screen.findByRole("button", { name: /Agree to 10 Jan 2030/ }));
    await waitFor(() => expect(posted()).toEqual([{ action: "agree", proposalIds: ["p1"] }]));
    await screen.findByText("Agreed.");
    unmount();
    show(true);
    expect(await screen.findByText(/You suggested 10 Jan 2030. Waiting for the customer/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Agree/ })).toBeNull();
  });

  it("needs a reason to move an agreed date", async () => {
    const agreed = offer({ agreedAt: "2026-12-21T09:00:00Z" });
    findings = [finding({ agreed: { dueOn: "2030-01-10", agreedAt: agreed.agreedAt, late: false }, history: [agreed] })];
    show();
    fireEvent.click(await screen.findByLabelText("Choose Weak login on a.example"));
    fireEvent.change(screen.getByLabelText("Fix by"), { target: { value: "2030-02-01" } });
    const send = screen.getByRole("button", { name: /Suggest this date/ }) as HTMLButtonElement;
    expect(send.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Why is the date moving?"), { target: { value: "Supplier delay" } });
    fireEvent.click(send);
    await waitFor(() => expect(posted()).toEqual([{ action: "propose", findingIds: ["f1"], dueOn: "2030-02-01", note: "Supplier delay" }]));
  });

  it("says when a date has passed, and when a fix is proved", async () => {
    findings = [finding({ agreed: { dueOn: "2026-12-01", agreedAt: "2026-11-01T00:00:00Z", late: true } }), finding({ id: "f2", title: "Old bug", fixed: true })];
    show();
    expect(await screen.findByText(/Late: agreed for/)).toBeTruthy();
    expect(screen.getByText("Shown to be fixed")).toBeTruthy();
    expect(screen.queryByLabelText("Choose Old bug on a.example")).toBeNull();
  });

  it("shows why it was refused, and what the work list didn't take", async () => {
    findings = [finding({ open: offer(), history: [offer()] })];
    answer = { ok: false, body: { error: "That date has been changed" } };
    show();
    fireEvent.click(await screen.findByRole("button", { name: /Agree/ }));
    expect((await screen.findByRole("alert")).textContent).toContain("That date has been changed");
    answer = { ok: true, body: { workListSaved: false } };
    await waitFor(() => expect((screen.getByRole("button", { name: /Agree/ }) as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(screen.getByRole("button", { name: /Agree/ }));
    expect(await screen.findByText(/set it there too/)).toBeTruthy();
  });
});
