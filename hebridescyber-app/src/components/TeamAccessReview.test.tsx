import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import TeamAccessReview from "./TeamAccessReview";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const PEOPLE = [
  { user_id: "m1", email: "sam@example.test", role: "admin", joined_at: "2026-01-01T00:00:00Z", two_step: true, last_active: new Date().toISOString() },
  { user_id: "m2", email: "jo@example.test", role: "member", joined_at: "2026-01-01T00:00:00Z", two_step: false, last_active: "2026-01-02T00:00:00Z" },
];
const state = (over = {}) => ({ reviewed_at: null, every_months: null, due_on: null, people: PEOPLE, ...over });

describe("TeamAccessReview", () => {
  const fetchMock = vi.fn();
  beforeEach(() => vi.stubGlobal("fetch", fetchMock.mockReset()));
  afterEach(() => vi.unstubAllGlobals());
  const sent = (method: string) => fetchMock.mock.calls.filter((c) => c[1]?.method === method).map((c) => JSON.parse(c[1].body));

  it("is confirmed only once every person has been ticked", async () => {
    let reviewed: string | null = null;
    fetchMock.mockImplementation(async (_url: string, init?: RequestInit) => {
      if (init?.method === "POST") return (reviewed = "2026-12-31T12:00:00Z"), json({ reviewed_at: reviewed, due_on: null });
      return json(state({ reviewed_at: reviewed }));
    });
    render(<TeamAccessReview token="tok" team="1" />);
    expect(await screen.findByText("Not reviewed yet.")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Start a review" }));
    const confirm = screen.getByRole("button", { name: "Confirm the review" });
    expect(confirm).toBeDisabled();
    expect(screen.getByText(/Last here 2 January 2026/)).toHaveTextContent("Not for over 90 days");
    fireEvent.click(screen.getByLabelText("sam@example.test still needs access"));
    expect(confirm).toBeDisabled();
    fireEvent.click(screen.getByLabelText("jo@example.test still needs access"));
    fireEvent.click(confirm);
    expect(await screen.findByText("Last reviewed 31 December 2026.")).toBeInTheDocument();
    expect(sent("POST")).toEqual([{ people: [{ user_id: "m1", role: "admin" }, { user_id: "m2", role: "member" }] }]);
    expect(screen.queryByRole("button", { name: "Confirm the review" })).toBeNull();
  });

  it("says when one is overdue, and changes how often", async () => {
    fetchMock.mockImplementation(async (_url: string, init?: RequestInit) => (init?.method === "PATCH" ? json({ every_months: 12, due_on: "2999-01-01" }) : json(state({ every_months: 3, reviewed_at: "2026-01-01T00:00:00Z", due_on: "2026-04-01" }))));
    render(<TeamAccessReview token="tok" team="1" />);
    expect(await screen.findByText(/was due on 1 April 2026/)).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Remind me"), { target: { value: "12" } });
    await waitFor(() => expect(sent("PATCH")).toEqual([{ every_months: 12 }]));
  });

  it("starts again when the team changed, and unticks everyone", async () => {
    fetchMock.mockImplementation(async (_url: string, init?: RequestInit) => (init?.method === "POST" ? json({ error: "The team has changed since you opened this. Check the list again." }, 409) : json(state())));
    render(<TeamAccessReview token="tok" team="1" />);
    fireEvent.click(await screen.findByRole("button", { name: "Start a review" }));
    for (const p of PEOPLE) fireEvent.click(screen.getByLabelText(`${p.email} still needs access`));
    fireEvent.click(screen.getByRole("button", { name: "Confirm the review" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("The team has changed");
    await waitFor(() => expect(screen.getByLabelText("sam@example.test still needs access")).not.toBeChecked());
  });

  it("shows nothing until the server has it, or when nobody is on the team", async () => {
    fetchMock.mockImplementation(async () => json({ error: "pending" }, 503));
    const { container, rerender } = render(<TeamAccessReview token="tok" team="1" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    expect(container).toBeEmptyDOMElement();
    fetchMock.mockImplementation(async () => json(state({ people: [] })));
    rerender(<TeamAccessReview token="tok" team="2" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(container).toBeEmptyDOMElement();
  });
});
