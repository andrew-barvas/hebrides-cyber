// The customer's engagement page: authorising a system, stopping, and taking one system out of a running test.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";

vi.mock("next/navigation", () => ({ useParams: () => ({ id: "e1" }) }));
vi.mock("@/components/app-shell/AppShell", () => ({ useAppSession: () => ({ accessToken: "t" }) }));
// Each of these has its own tests, and loads its own data.
vi.mock("@/components/engagements/FixDates", () => ({ FixDates: () => null }));
vi.mock("@/components/engagements/Leftovers", () => ({ Leftovers: () => null }));
vi.mock("@/components/engagements/MessageThread", () => ({ MessageThread: () => null }));
vi.mock("@/components/engagements/ReadinessList", () => ({ ReadinessList: () => null }));
vi.mock("@/components/engagements/RiskDecisions", () => ({ RiskDecisions: () => null }));
vi.mock("@/components/engagements/ScopeRequests", () => ({ ScopeRequests: ({ onAdded }: { onAdded: (m: string) => void }) => <button onClick={() => onAdded("new.example is now in the test.")}>Approved elsewhere</button> }));
vi.mock("@/components/engagements/TestTickets", () => ({ TestTickets: () => null }));
vi.mock("@/components/engagements/WhoTests", () => ({ WhoTests: () => null }));
vi.mock("./EngagementProgressSection", () => ({ default: () => null }));
vi.mock("./EngagementComparisonSection", () => ({ default: () => null }));
vi.mock("./EngagementFollowUpSection", () => ({ default: () => null }));
vi.mock("./EngagementHandlingSection", () => ({ default: () => null }));
vi.mock("./EngagementReportSection", () => ({ default: () => null }));
vi.mock("./ChainMapSection", () => ({ default: () => null }));

import EngagementStatusPage from "./page";

const day = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString();
const WORDING = "I give Hebrides Cyber permission to test shop.test. Terms reference: abc.";
const host = (over: object = {}) => ({ host: "shop.test", included: true, targetUrls: ["https://shop.test"], authorization: null, consentWording: WORDING, ...over });
let view: { engagement: object; scope: object[]; contacts: object[]; testingWindows: object[] };
const request = vi.fn();

beforeEach(() => {
  view = {
    engagement: { id: "e1", owner: "o1", reference: "ENG-1", customer_name: "Acme", state: "scoped", scan_profile: "offensive", window_start: day(1), window_end: day(2), expires_at: day(3), contract_signed_at: null, roe_signed_at: null, aborted_at: null, closed_at: null, abort_reason: null },
    scope: [host()],
    contacts: [],
    testingWindows: [],
  };
  request.mockReset().mockImplementation(async (_url: string, init?: RequestInit) => ({ ok: true, status: 200, json: async () => (init?.method ? {} : view) }));
  vi.stubGlobal("fetch", request);
});
const sent = (path: string) => request.mock.calls.filter((c) => c[0] === path && c[1]?.method === "POST").map((c) => JSON.parse(c[1].body));

describe("the speed limit", () => {
  it("is shown, and shown again as saved once it is lowered", async () => {
    view.engagement = { ...view.engagement, state: "in_window", max_requests_per_second: 5 };
    render(<EngagementStatusPage />);
    expect(await screen.findByText("No more than 5 requests a second to each system.")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Requests a second, 1 to 50"), { target: { value: "2" } });
    view.engagement = { ...view.engagement, max_requests_per_second: 2 };
    fireEvent.click(screen.getByRole("button", { name: "Save speed limit" }));
    expect(await screen.findByText("No more than 2 requests a second to each system.")).toBeInTheDocument();
    expect(screen.getByText(/The speed limit is now 2 requests a second/)).toBeInTheDocument();
  });
});

describe("authorising a system", () => {
  it("shows the wording we built and sends back exactly that", async () => {
    render(<EngagementStatusPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Authorise testing" }));
    fireEvent.click(screen.getByRole("checkbox", { name: WORDING }));
    fireEvent.click(screen.getByRole("button", { name: "Authorise" }));
    await waitFor(() => expect(sent("/api/account/offensive-authorization")).toMatchObject([{ targetUrl: "https://shop.test", acknowledge: true, engagementId: "e1", scope: WORDING }]));
  });

  it("asks again when the terms have widened since, and only then", async () => {
    view.scope = [host({ authorization: { authorized_at: day(-1), expires_at: day(3), coversTerms: false } })];
    const { unmount } = render(<EngagementStatusPage />);
    expect(await screen.findByText(/terms have changed since you authorised this/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Authorise testing" })).toBeInTheDocument();
    unmount();
    view.scope = [host({ authorization: { authorized_at: day(-1), expires_at: day(3), coversTerms: true } })];
    render(<EngagementStatusPage />);
    expect(await screen.findByText(/^Authorised until/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Authorise testing" })).not.toBeInTheDocument();
  });

  it("doesn't ask again once testing is approved, when it can no longer be signed", async () => {
    view.engagement = { ...view.engagement, state: "in_window" };
    view.scope = [host({ authorization: { authorized_at: day(-1), expires_at: day(3), coversTerms: false } })];
    render(<EngagementStatusPage />);
    expect(await screen.findByText(/^Authorised until/)).toBeInTheDocument();
    expect(screen.queryByText(/terms have changed/)).not.toBeInTheDocument();
  });

  it("has nothing to sign before the window is set", async () => {
    view.scope = [host({ consentWording: null })];
    render(<EngagementStatusPage />);
    expect(await screen.findByText(/once the testing window is set/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Authorise testing" })).not.toBeInTheDocument();
  });
});

it("offers to add a system only once the test is authorised, and loads the scope again when one joins", async () => {
  const { unmount } = render(<EngagementStatusPage />);
  await screen.findByRole("button", { name: "Authorise testing" });
  expect(screen.queryByRole("button", { name: "Approved elsewhere" })).toBeNull();
  unmount();
  view.engagement = { ...view.engagement, state: "in_window" };
  render(<EngagementStatusPage />);
  const joined = await screen.findByRole("button", { name: "Approved elsewhere" });
  view.scope = [host(), host({ host: "new.example" })];
  fireEvent.click(joined);
  expect(await screen.findByText("new.example is now in the test.")).toBeInTheDocument();
  expect(await screen.findByRole("button", { name: "Take new.example out of the test" })).toBeInTheDocument();
});

it("keeps the stop button working when an authorisation fails to send", async () => {
  render(<EngagementStatusPage />);
  fireEvent.click(await screen.findByRole("button", { name: "Authorise testing" }));
  fireEvent.click(screen.getByRole("checkbox"));
  request.mockRejectedValueOnce(new Error("offline"));
  fireEvent.click(screen.getByRole("button", { name: "Authorise" }));
  expect(await screen.findByText(/Couldn't record the authorisation/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Stop testing now" }));
  expect(screen.getByRole("button", { name: "Yes, stop testing" })).toBeEnabled();
});

it("leaves the stop button ready to press again when the connection drops", async () => {
  view.engagement = { ...view.engagement, state: "in_window" };
  render(<EngagementStatusPage />);
  fireEvent.click(await screen.findByRole("button", { name: "Stop testing now" }));
  request.mockRejectedValueOnce(new Error("offline"));
  const stop = screen.getByRole("button", { name: "Yes, stop testing" });
  fireEvent.click(stop);
  expect(await screen.findByText(/The stop didn't go through. Try again/)).toBeInTheDocument();
  expect(stop).toBeEnabled();
});

describe("taking a system out, on the customer's page", () => {
  const system = (name: string, more: object = {}) => ({ host: name, included: true, targetUrls: [], authorization: null, takenOut: null, ...more });
  let state: string;
  let scope: ReturnType<typeof system>[];
  const sent = vi.fn();

  beforeEach(() => {
    state = "in_window";
    scope = [system("a.example"), system("b.example"), system("never.example", { included: false })];
    sent.mockReset();
    vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
      if (init?.method === "POST") {
        sent(url, JSON.parse(init.body as string));
        scope = scope.map((s) => (s.host === "a.example" ? system("a.example", { included: false, takenOut: { at: "2026-12-28T10:00:00Z", reason: "Busy week" } }) : s));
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
