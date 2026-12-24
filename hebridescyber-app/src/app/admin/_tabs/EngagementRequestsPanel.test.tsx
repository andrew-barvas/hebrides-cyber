import { beforeEach, expect, it, vi } from "vitest";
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
