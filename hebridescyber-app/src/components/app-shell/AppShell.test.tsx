import { describe, it, expect, vi, beforeEach } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";

const { getSessionMock, getMfaMock, replaceMock, subscriptionRow, subscriptionError, endOldMock, endIdleMock, authListener } = vi.hoisted(() => ({
  getSessionMock: vi.fn(),
  getMfaMock: vi.fn(),
  replaceMock: vi.fn(),
  subscriptionRow: { current: null as Record<string, unknown> | null },
  subscriptionError: { current: [] as boolean[] },
  endOldMock: vi.fn(async () => false),
  endIdleMock: vi.fn(async () => false),
  authListener: { current: null as ((event: string, session: unknown) => void) | null },
}));

vi.mock("next/navigation", () => ({
  usePathname: () => "/dashboard/assets",
  useRouter: () => ({ replace: replaceMock, push: vi.fn() }),
}));

vi.mock("@/lib/auth", () => ({
  getSession: getSessionMock,
  getMfaAssuranceLevel: getMfaMock,
  endOldSignIn: endOldMock,
  endIdleSignIn: endIdleMock,
  signOutHere: vi.fn(async () => undefined),
}));

vi.mock("@/lib/supabaseClient", () => ({
  supabase: {
    auth: {
      onAuthStateChange: (cb: (event: string, session: unknown) => void) => {
        authListener.current = cb;
        return { data: { subscription: { unsubscribe: vi.fn() } } };
      },
    },
    from: () => ({
      select: () => ({ maybeSingle: () => Promise.resolve(subscriptionError.current.shift() ? { data: null, error: { message: "timeout" } } : { data: subscriptionRow.current, error: null }) }),
    }),
  },
}));

vi.mock("@/lib/saveForSure", async (original) => {
  const real = await original<typeof import("@/lib/saveForSure")>();
  return { ...real, readForSure: (what: string, read: Parameters<typeof real.readForSure>[1]) => real.readForSure(what, read, async () => {}) };
});

import AppShell, { effectivePlan, useAppSession } from "./AppShell";

function SessionProbe() {
  const s = useAppSession();
  return (
    <p data-testid="probe">
      {s.userId}|{s.email}|{s.plan}|{s.billingPlan}|{String(s.planStatus)}|{s.slackWebhookUrl}
    </p>
  );
}

const session = { user: { id: "user-1", email: "owner@example.com" }, access_token: "tok" };

beforeEach(() => {
  getSessionMock.mockReset().mockResolvedValue(session);
  endOldMock.mockReset().mockResolvedValue(false);
  endIdleMock.mockReset().mockResolvedValue(false);
  getMfaMock.mockReset().mockResolvedValue({ currentLevel: "aal1", nextLevel: "aal1" });
  replaceMock.mockReset();
  subscriptionError.current = [];
  subscriptionRow.current = { plan: "pro", status: "active", slack_webhook_url: "https://hooks.slack.com/x", ms_teams_webhook_url: null };
});

describe("effectivePlan", () => {
  it("only grants the stored plan while the subscription is active", () => {
    expect(effectivePlan("pro", "active")).toBe("pro");
    expect(effectivePlan("pro", "past_due")).toBe("none");
    expect(effectivePlan("agency", null)).toBe("none");
  });
});

describe("AppShell", () => {
  it("doesn't treat a paying customer as having no plan when the read fails", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    subscriptionError.current = [true, true, true];
    render(
      <AppShell>
        <SessionProbe />
      </AppShell>
    );
    const retry = await screen.findByRole("button", { name: "Try again" });
    expect(screen.queryByTestId("probe")).toBeNull();
    expect(screen.queryByText("Your session has ended")).toBeNull();
    act(() => retry.click());
    expect(await screen.findByTestId("probe")).toHaveTextContent("|pro|pro|active|");
  });

  it("keeps the plan it has when a later refresh fails", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    function Refresh() {
      const s = useAppSession();
      return <button onClick={() => void s.refreshSubscription()}>{`refresh ${s.plan}`}</button>;
    }
    render(
      <AppShell>
        <Refresh />
      </AppShell>
    );
    const button = await screen.findByRole("button", { name: "refresh pro" });
    subscriptionError.current = [true, true, true];
    fireEvent.click(button);
    await waitFor(() => expect(subscriptionError.current).toEqual([]));
    expect(screen.getByRole("button", { name: "refresh pro" })).toBeInTheDocument();
  });

  it("provides the session and subscription to every page inside it", async () => {
    render(
      <AppShell>
        <SessionProbe />
      </AppShell>
    );
    expect(await screen.findByTestId("probe")).toHaveTextContent("user-1|owner@example.com|pro|pro|active|https://hooks.slack.com/x");
  });

  it("gives pages the new token when the session changes, and ignores another person's", async () => {
    function TokenProbe() {
      return <p data-testid="token">{useAppSession().accessToken}</p>;
    }
    render(
      <AppShell>
        <TokenProbe />
      </AppShell>
    );
    expect(await screen.findByTestId("token")).toHaveTextContent("tok");
    act(() => authListener.current?.("MFA_CHALLENGE_VERIFIED", { ...session, access_token: "tok-after-second-step" }));
    expect(screen.getByTestId("token")).toHaveTextContent("tok-after-second-step");
    act(() => authListener.current?.("SIGNED_IN", { user: { id: "user-2" }, access_token: "other" }));
    act(() => authListener.current?.("SIGNED_OUT", null));
    expect(screen.getByTestId("token")).toHaveTextContent("tok-after-second-step");
  });

  it("keeps billingPlan but drops feature access for a past_due subscription", async () => {
    subscriptionRow.current = { plan: "agency", status: "past_due" };
    render(
      <AppShell>
        <SessionProbe />
      </AppShell>
    );
    expect(await screen.findByTestId("probe")).toHaveTextContent("|none|agency|past_due|");
  });

  it("treats an account with no subscription row as the free tier", async () => {
    subscriptionRow.current = null;
    render(
      <AppShell>
        <SessionProbe />
      </AppShell>
    );
    expect(await screen.findByTestId("probe")).toHaveTextContent("|none|none|null|");
  });

  // Regression guard: the AAL2 step-up used to run on /dashboard only, so
  // /account and every /dashboard/* sub-page skipped it.
  it("sends an MFA-enrolled session that hasn't completed its challenge to the MFA page, without rendering the page", async () => {
    getMfaMock.mockResolvedValue({ currentLevel: "aal1", nextLevel: "aal2" });
    render(
      <AppShell>
        <SessionProbe />
      </AppShell>
    );
    await waitFor(() => expect(replaceMock).toHaveBeenCalledWith("/login/mfa-challenge"));
    expect(screen.queryByTestId("probe")).not.toBeInTheDocument();
  });

  it("offers a sign-in link back to the current page when the session has gone", async () => {
    getSessionMock.mockResolvedValue(null);
    render(
      <AppShell>
        <SessionProbe />
      </AppShell>
    );
    expect(await screen.findByText("Your session has ended")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Sign in" })).toHaveAttribute("href", "/login?redirect=%2Fdashboard%2Fassets");
    expect(screen.queryByTestId("probe")).not.toBeInTheDocument();
  });

  it("renders the navigation while the session is still loading", () => {
    getSessionMock.mockReturnValue(new Promise(() => {}));
    render(
      <AppShell>
        <SessionProbe />
      </AppShell>
    );
    expect(screen.getAllByRole("navigation", { name: "Dashboard" }).length).toBeGreaterThan(0);
    expect(screen.queryByTestId("probe")).not.toBeInTheDocument();
  });

  it("throws a clear error if a page uses the session outside the shell", () => {
    const spy = vi.spyOn(console, "error").mockImplementation(() => {});
    expect(() => render(<SessionProbe />)).toThrow("useAppSession() must be called inside <AppShell>");
    spy.mockRestore();
  });
});

it("opens signed out when the browser was left longer than they chose, without loading the account", async () => {
  endIdleMock.mockResolvedValue(true);
  render(
    <AppShell>
      <SessionProbe />
    </AppShell>
  );
  expect(await screen.findByText(/Nobody had used this browser for the time you chose/)).toBeInTheDocument();
  expect(screen.queryByTestId("probe")).toBeNull();
  expect(getSessionMock).not.toHaveBeenCalled();
});

it("ends a sign-in that is 30 days old, and says why instead of showing the dashboard", async () => {
  endOldMock.mockResolvedValue(true);
  render(
    <AppShell>
      <SessionProbe />
    </AppShell>
  );
  expect(await screen.findByText(/It has been 30 days since you signed in/)).toBeInTheDocument();
  expect(getSessionMock).not.toHaveBeenCalled();
  expect(screen.queryByTestId("probe")).toBeNull();
  expect(screen.getByRole("link", { name: "Sign in" })).toHaveAttribute("href", expect.stringContaining("/login?redirect="));
});

it("tells someone whose sign-in ends while the page is open, without taking the page away", async () => {
  // Only the repeating timer: React needs its own.
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
  const startTimer = vi.spyOn(globalThis, "setInterval");
  try {
    const began = Math.floor(Date.now() / 1000) - 31 * 86_400;
    getSessionMock.mockResolvedValue({ ...session, access_token: `h.${btoa(JSON.stringify({ iat: began + 31 * 86_400, amr: [{ method: "otp", timestamp: began }] }))}.s` });
    render(
      <AppShell>
        <input aria-label="note" />
      </AppShell>
    );
    fireEvent.change(await screen.findByLabelText("note"), { target: { value: "half written" } });
    // The page can show a moment before its timer starts.
    await vi.waitFor(() => expect(startTimer).toHaveBeenCalledWith(expect.any(Function), 60_000));
    act(() => void vi.advanceTimersByTime(60_000));
    expect(screen.getByRole("alert")).toHaveTextContent(/nothing more can be saved from this page/);
    expect(screen.getByLabelText("note")).toHaveValue("half written");
  } finally {
    startTimer.mockRestore();
    vi.useRealTimers();
  }
});
