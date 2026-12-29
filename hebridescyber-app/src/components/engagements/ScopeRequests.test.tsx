import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { ScopeRequestView, ScopeRequestsView } from "@/lib/engagementScopeRequests";
import { ScopeRequests } from "./ScopeRequests";

const request = (more: Partial<ScopeRequestView> = {}): ScopeRequestView => ({ id: "r1", host: "new.example", putBack: false, reason: "Forgot it", status: "asked", askedByCustomer: false, askedAt: "2026-12-29T10:00:00Z", wording: "I own new.example and agree.", signedAt: null, decidedAt: null, note: null, asker: null, approver: null, canApprove: false, ...more });
let view: ScopeRequestsView;
let refuse: string | null;
const sent = vi.fn();
const onAdded = vi.fn();

beforeEach(() => {
  view = { canAsk: true, choices: [{ host: "shop.example", name: "Shop" }], requests: [], versions: [] };
  refuse = null;
  sent.mockReset();
  onAdded.mockReset();
  vi.stubGlobal("fetch", vi.fn(async (_url: string, init?: RequestInit) => {
    if (init?.method !== "POST") return { ok: true, json: async () => view } as Response;
    sent(JSON.parse(init.body as string));
    return { ok: refuse === null, json: async () => (refuse ? { error: refuse } : { ok: true }) } as Response;
  }));
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});
const show = (asTeam = false) => render(<ScopeRequests engagementId="e1" accessToken="t" asTeam={asTeam} onAdded={onAdded} />);

describe("adding a system to a running test", () => {
  it("lets the customer ask for one, and says nothing is tested until it is signed and approved", async () => {
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Add a system" }));
    expect(screen.getByText(/Nothing is tested on it until you sign/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("System"), { target: { value: "shop.example" } });
    fireEvent.change(screen.getByLabelText("Why add it?"), { target: { value: "We forgot it" } });
    fireEvent.click(screen.getByRole("button", { name: "Ask for it to be added" }));
    await waitFor(() => expect(sent).toHaveBeenCalledWith({ action: "ask", host: "shop.example", reason: "We forgot it" }));
  });

  it("keeps the form and says why when it is refused", async () => {
    refuse = "That system is already in the test.";
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Add a system" }));
    fireEvent.change(screen.getByLabelText("System"), { target: { value: "shop.example" } });
    fireEvent.change(screen.getByLabelText("Why add it?"), { target: { value: "We forgot it" } });
    fireEvent.click(screen.getByRole("button", { name: "Ask for it to be added" }));
    expect(await screen.findByText("That system is already in the test.")).toBeInTheDocument();
    expect(screen.getByLabelText("Why add it?")).toHaveValue("We forgot it");
  });

  it("the customer signs the exact words, only once the box is ticked", async () => {
    view.requests = [request()];
    show();
    const sign = await screen.findByRole("button", { name: "Sign for new.example" });
    expect(sign).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox", { name: "I own new.example and agree." }));
    fireEvent.click(sign);
    await waitFor(() => expect(sent).toHaveBeenCalledWith({ action: "sign", requestId: "r1", agree: true, wording: "I own new.example and agree." }));
    expect(screen.queryByRole("button", { name: /Approve/ })).toBeNull();
  });

  it("a tick doesn't carry over to words that have changed since", async () => {
    refuse = "The terms have changed since this was shown.";
    view.requests = [request()];
    show();
    fireEvent.click(await screen.findByRole("checkbox"));
    view = { ...view, requests: [request({ wording: "New words." })] };
    fireEvent.click(screen.getByRole("button", { name: "Sign for new.example" }));
    expect(await screen.findByRole("checkbox", { name: "New words." })).not.toBeChecked();
    expect(screen.getByRole("button", { name: "Sign for new.example" })).toBeDisabled();
  });

  it("the customer can withdraw one that is waiting", async () => {
    view.requests = [request({ status: "signed", askedByCustomer: true })];
    show();
    fireEvent.click(await screen.findByRole("button", { name: "Withdraw the request for new.example" }));
    await waitFor(() => expect(sent).toHaveBeenCalledWith({ action: "withdraw", requestId: "r1" }));
  });

  it("shows an approver what changes before they approve, and reloads the scope after", async () => {
    view.requests = [request({ status: "signed", putBack: true, asker: "ada@example.test", canApprove: true, signedAt: "2026-12-29T11:00:00Z" })];
    show(true);
    expect(await screen.findByText(/Asked for by ada@example.test/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Sign for/ })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Approve new.example" }));
    expect(sent).not.toHaveBeenCalled();
    expect(screen.getByText(/may be tested at the agreed times as soon as you approve/)).toBeInTheDocument();
    expect(screen.getByText("I own new.example and agree.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Yes, add it to the test" }));
    await waitFor(() => expect(sent).toHaveBeenCalledWith({ action: "approve", requestId: "r1" }));
    await waitFor(() => expect(onAdded).toHaveBeenCalled());
  });

  it("tells an admin who can't approve it why, and still lets them refuse with a reason", async () => {
    view.requests = [request({ status: "signed", asker: "ada@example.test" })];
    show(true);
    expect(await screen.findByText(/Someone else has to approve this/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Approve new.example" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Refuse new.example" }));
    const send = screen.getByRole("button", { name: "Refuse it" });
    expect(send).toBeDisabled();
    fireEvent.change(screen.getByLabelText("Why not? The customer sees this."), { target: { value: "Too late" } });
    fireEvent.click(send);
    await waitFor(() => expect(sent).toHaveBeenCalledWith({ action: "refuse", requestId: "r1", note: "Too late" }));
  });

  it("lists what happened to old requests and every version of the scope", async () => {
    view = { ...view, canAsk: false, requests: [request({ status: "refused", note: "Too late", decidedAt: "2026-12-29T12:00:00Z" }), request({ id: "r2", host: "b.example", status: "lapsed" })], versions: [
      { version: 1, kind: "authorised", host: null, inScope: ["a.example"], excluded: ["never.example"], takenOut: [], at: "2026-12-28T10:00:00Z", askedByCustomer: false, asker: null, approver: null },
      { version: 2, kind: "added", host: "new.example", inScope: ["a.example", "new.example"], excluded: ["never.example"], takenOut: [], at: "2026-12-29T10:00:00Z", askedByCustomer: true, asker: null, approver: null },
    ] };
    show();
    expect(await screen.findByText(/Refused/)).toBeInTheDocument();
    expect(screen.getByText(/Too late/)).toBeInTheDocument();
    expect(screen.getByText(/testing ended before it was approved/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Add a system" })).toBeNull();
    const list = within(screen.getByRole("list", { name: "Versions of the scope" }));
    expect(list.getByText(/Version 2/)).toHaveTextContent(/new\.example added/);
    expect(list.getByText(/Version 1/)).toHaveTextContent(/authorised with this scope/);
  });

  it("says nothing when there is nothing to say or do", async () => {
    view = { canAsk: false, choices: [], requests: [], versions: [] };
    const { container } = show();
    await waitFor(() => expect(fetch).toHaveBeenCalled());
    await waitFor(() => expect(container.querySelector("button")).toBeNull());
    expect(container).toHaveTextContent("");
  });

  it("says so when it can't be loaded", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => ({ ok: false, json: async () => ({}) }) as Response));
    show();
    expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
  });
});
