// The customer's engagement page: taking one system out of a running test.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";

vi.mock("next/navigation", () => ({ useParams: () => ({ id: "e1" }) }));
vi.mock("@/components/app-shell/AppShell", () => ({ useAppSession: () => ({ accessToken: "t" }) }));
// Each of these has its own tests, and loads its own data.
vi.mock("@/components/engagements/FixDates", () => ({ FixDates: () => null }));
vi.mock("@/components/engagements/MessageThread", () => ({ MessageThread: () => null }));
vi.mock("@/components/engagements/ReadinessList", () => ({ ReadinessList: () => null }));
vi.mock("@/components/engagements/RiskDecisions", () => ({ RiskDecisions: () => null }));
vi.mock("@/components/engagements/WhoTests", () => ({ WhoTests: () => null }));
vi.mock("./EngagementProgressSection", () => ({ default: () => null }));
vi.mock("./EngagementComparisonSection", () => ({ default: () => null }));
vi.mock("./EngagementFollowUpSection", () => ({ default: () => null }));
vi.mock("./EngagementHandlingSection", () => ({ default: () => null }));
vi.mock("./EngagementReportSection", () => ({ default: () => null }));
vi.mock("./ChainMapSection", () => ({ default: () => null }));

import EngagementStatusPage from "./page";

const host = (name: string, more: object = {}) => ({ host: name, included: true, targetUrls: [], authorization: null, takenOut: null, ...more });
let state: string;
let scope: ReturnType<typeof host>[];
const sent = vi.fn();

beforeEach(() => {
  state = "in_window";
  scope = [host("a.example"), host("b.example"), host("never.example", { included: false })];
  sent.mockReset();
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    if (init?.method === "POST") {
      sent(url, JSON.parse(init.body as string));
      scope = scope.map((s) => (s.host === "a.example" ? host("a.example", { included: false, takenOut: { at: "2026-12-28T10:00:00Z", reason: "Busy week" } }) : s));
      return { ok: true, json: async () => ({}) } as Response;
    }
    return { ok: true, json: async () => ({ engagement: { id: "e1", reference: "ENG-1", state, scan_profile: "exposure", window_start: null, window_end: null, expires_at: null }, scope, contacts: [], testingWindows: [] }) } as Response;
  }));
});
// The page goes first: one still on screen would load again with the real fetch.
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("taking a system out, on the customer's page", () => {
  it("moves it to its own list with when and why, and leaves the others in", async () => {
    render(<EngagementStatusPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Take a.example out of the test" }));
    fireEvent.click(screen.getByRole("button", { name: "Yes, take it out" }));
    const list = within((await screen.findByRole("heading", { name: "Taken out part-way" })).parentElement!);
    expect(sent).toHaveBeenCalledWith("/api/engagements/e1/take-out", { host: "a.example" });
    expect(list.getByText(/: Busy week/)).toHaveTextContent("a.example");
    expect(screen.queryByRole("button", { name: "Take a.example out of the test" })).toBeNull();
    expect(screen.getByRole("button", { name: "Take b.example out of the test" })).toBeInTheDocument();
    // One agreed to be left out from the start was never tested, so it isn't mixed in.
    expect(within(screen.getByRole("heading", { name: "Explicitly out of scope" }).nextElementSibling as HTMLElement).queryByText("a.example")).toBeNull();
    await waitFor(() => expect(screen.getByText(/a\.example is out of the test/)).toBeInTheDocument());
  });

  it.each(["booked", "scoped", "reported", "closed", "aborted"])("isn't offered when the engagement is %s", async (s) => {
    state = s;
    render(<EngagementStatusPage />);
    expect((await screen.findAllByText("a.example")).length).toBeGreaterThan(0);
    expect(screen.queryByRole("button", { name: /out of the test/ })).toBeNull();
  });
});
