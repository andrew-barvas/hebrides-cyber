import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import EngagementRequestsPanel from "./EngagementRequestsPanel";

const { apiFetch } = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("../_shared", async (original) => ({ ...(await original<typeof import("../_shared")>()), apiFetch }));
const row = { id: "q1", owner: "o1", owner_email: "owner@example.test", status: "open", organisation: "Acme", systems: ["a.example"], goal: "Goal", timing: "March", answer: "", engagement_id: null, created_at: "2026-12-20T00:00:00Z" };
let rows: object[];
let answer: object;
beforeEach(() => {
  rows = [row];
  answer = {};
  apiFetch.mockReset().mockImplementation(async (_u: string, _t: string, init?: RequestInit) => {
    if (!init) return { requests: rows };
    rows = [];
    return answer;
  });
});

it("books a request, opens it, and names what isn't proved", async () => {
  answer = { engagementId: "e2", notAdded: ["a.example"] };
  const onBooked = vi.fn();
  render(<EngagementRequestsPanel token="t" onBooked={onBooked} />);
  expect(await screen.findByText("Acme")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Book it" })).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Reference"), { target: { value: "ENG-2" } });
  fireEvent.click(screen.getByRole("button", { name: "Book it" }));
  expect(await screen.findByText(/hasn't proved these are theirs yet.*a\.example/)).toBeInTheDocument();
  expect(onBooked).toHaveBeenCalledExactlyOnceWith("e2");
});

it("declines only with a reason, and shows nothing when there are no requests", async () => {
  const { unmount } = render(<EngagementRequestsPanel token="t" onBooked={vi.fn()} />);
  expect(await screen.findByRole("button", { name: "Decline" })).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Reason, if declining"), { target: { value: "Full" } });
  fireEvent.click(screen.getByRole("button", { name: "Decline" }));
  expect(await screen.findByText(/The customer can see your reason/)).toBeInTheDocument();
  unmount();
  const before = apiFetch.mock.calls.length;
  const { container } = render(<EngagementRequestsPanel token="t" onBooked={vi.fn()} />);
  await waitFor(() => expect(apiFetch.mock.calls.length).toBeGreaterThan(before));
  expect(container).toBeEmptyDOMElement();
});

describe("quotes", () => {
  const quote = { id: "k1", request_id: "q1", owner: "o1", status: "sent", reference: "ENG-7", scan_profile: "safe", systems: ["a.example"], includes: "A report", days: 2, price_pence: 125_050, vat: "included", valid_until: "2999-01-01", sent_at: "2026-12-21T00:00:00Z", sent_by: "a1", answered_at: null, accepted_name: null, decline_reason: "" };
  const posted = () => apiFetch.mock.calls.filter((c) => c[2]).map((c) => JSON.parse(String(c[2].body)));

  it("prices a request, showing what the customer will see", async () => {
    render(<EngagementRequestsPanel token="t" onBooked={vi.fn()} />);
    fireEvent.click(await screen.findByRole("button", { name: "Write a quote" }));
    const send = screen.getByRole("button", { name: "Send the quote" });
    const fill = (label: string | RegExp, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });
    expect(screen.getByLabelText(/Systems in the price/)).toHaveValue("a.example");
    fill("Engagement reference", "ENG-7");
    fill("Price in pounds", "4,000");
    fill("Days of work", "2.5");
    fill(/What's included/, "A report");
    // Somebody has to say what VAT does: a wrong guess is a wrong price.
    expect(send).toBeDisabled();
    fill("VAT", "extra");
    expect(screen.getByText(/The customer will see: £4,000 plus VAT \(£4,800/)).toBeInTheDocument();
    fireEvent.click(send);
    expect(await screen.findByText(/Quote sent\. The customer can accept it/)).toBeInTheDocument();
    expect(posted()).toMatchObject([{ action: "quote", requestId: "q1", reference: "ENG-7", systems: ["a.example"], days: 2.5, pricePence: 400_000, vat: "extra", scanProfile: "exposure" }]);
  });

  it("starts a change from the last quote, and can take it back", async () => {
    rows = [{ ...row, quote }];
    render(<EngagementRequestsPanel token="t" onBooked={vi.fn()} />);
    expect(await screen.findByText(/£1,250\.50, including VAT\. Waiting for their answer, until 2999-01-01/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Change the quote" }));
    expect(screen.getByLabelText("Price in pounds")).toHaveValue("1250.5");
    expect(screen.getByRole("button", { name: "Replace the quote" })).toBeEnabled();
    fireEvent.click(screen.getByRole("button", { name: "Take the quote back" }));
    expect(await screen.findByText(/can no longer accept it/)).toBeInTheDocument();
    expect(posted()).toEqual([{ requestId: "q1", action: "withdraw_quote" }]);
  });

  it("says why one was turned down, and lists what to invoice", async () => {
    rows = [{ ...row, quote: { ...quote, status: "declined", decline_reason: "Too much" } }];
    apiFetch.mockResolvedValue({ requests: rows, accepted: [{ ...quote, id: "k2", reference: "ENG-8", status: "accepted", accepted_name: "Sam", answered_at: "2026-12-22T00:00:00Z", owner_email: "b@example.test" }] });
    render(<EngagementRequestsPanel token="t" onBooked={vi.fn()} />);
    expect(await screen.findByText(/Turned down: Too much/)).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Accepted quotes" })).toHaveTextContent(/ENG-8 b@example\.test: £1,250\.50.*Accepted by Sam on 2026-12-22/);
  });
});
