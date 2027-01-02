import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import EngagementRequestSection from "./EngagementRequestSection";

const fetchMock = vi.fn();
let data: { enabled: boolean; requests: object[] };
let refuse: string | null;
beforeEach(() => {
  refuse = null;
  data = { enabled: true, requests: [] };
  fetchMock.mockReset().mockImplementation(async (_u: string, init?: RequestInit) => (init?.method === "POST" ? { ok: !refuse, json: async () => ({ error: refuse }) } : { ok: true, json: async () => data }));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());
const posted = () => fetchMock.mock.calls.filter((c) => c[1]?.method === "POST").map((c) => JSON.parse(String(c[1].body)));
const request = { id: "q1", status: "open", organisation: "Acme", systems: ["a.example"], goal: "G", timing: "", answer: "", engagement_id: null, created_at: "2026-12-20T00:00:00Z" };

it("shows nothing while requests are off", async () => {
  data.enabled = false;
  const { container } = render(<EngagementRequestSection accessToken="t" />);
  await waitFor(() => expect(fetchMock).toHaveBeenCalled());
  expect(container).toBeEmptyDOMElement();
});

it("sends a request, keeping the form on a refusal", async () => {
  render(<EngagementRequestSection accessToken="t" />);
  fireEvent.click(await screen.findByRole("button", { name: "Ask for a test" }));
  const send = screen.getByRole("button", { name: "Send request" });
  expect(send).toBeDisabled();
  fireEvent.change(screen.getByLabelText("Organisation"), { target: { value: "Acme" } });
  fireEvent.change(screen.getByLabelText(/Websites or systems/), { target: { value: "a.example\nb.example, " } });
  fireEvent.change(screen.getByLabelText("What do you want to find out?"), { target: { value: "Goal" } });
  refuse = "Not a web address";
  fireEvent.click(send);
  expect(await screen.findByRole("alert")).toHaveTextContent("Not a web address");
  refuse = null;
  data.requests = [request];
  fireEvent.click(send);
  expect(await screen.findByText(/Waiting for our answer/)).toBeInTheDocument();
  expect(posted()[1]).toEqual({ action: "send", organisation: "Acme", systems: ["a.example", "b.example"], goal: "Goal", timing: "" });
  expect(screen.queryByRole("button", { name: "Ask for a test" })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Cancel this request" }));
  await waitFor(() => expect(posted()[2]).toEqual({ action: "cancel", requestId: "q1" }));
});

it("shows the answer, and lets them ask again", async () => {
  data.requests = [{ ...request, status: "declined", answer: "We're full until March." }];
  render(<EngagementRequestSection accessToken="t" />);
  expect(await screen.findByText("We're full until March.")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Ask for a test" })).toBeInTheDocument();
});

it("books the test when they accept, and says what to prove next", async () => {
  const quote = { id: "k1", request_id: "q1", status: "sent", reference: "ENG-7", systems: ["a.example"], includes: "A report", days: 2, price_pence: 100_000, vat: "none", valid_until: "2999-01-01", sent_at: "2026-12-21T00:00:00Z", answered_at: null, accepted_name: null, decline_reason: "" };
  data.requests = [{ ...request, quote }];
  fetchMock.mockImplementation(async (_u: string, init?: RequestInit) => {
    if (init?.method !== "POST") return { ok: true, json: async () => data };
    data.requests = [{ ...request, status: "booked", quote: { ...quote, status: "accepted", accepted_name: "Sam", answered_at: "2026-12-22T00:00:00Z" } }];
    return { ok: true, json: async () => ({ engagementId: "e1", notAdded: ["a.example"] }) };
  });
  const onBooked = vi.fn();
  render(<EngagementRequestSection accessToken="t" onBooked={onBooked} />);
  expect(await screen.findByText(/Quote sent, asked/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Accept this quote" }));
  fireEvent.change(screen.getByLabelText("Your full name"), { target: { value: "Sam" } });
  fireEvent.click(screen.getByRole("button", { name: "Accept and book the test" }));
  expect(await screen.findByText(/Nothing is tested yet.*prove these are yours.*a\.example/)).toBeInTheDocument();
  expect(await screen.findByText(/Accepted by Sam/)).toBeInTheDocument();
  expect(onBooked).toHaveBeenCalledOnce();
});
