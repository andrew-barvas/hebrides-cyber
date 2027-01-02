import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { render, screen, fireEvent, waitFor } from "@testing-library/react";

const { refreshMock, getSessionMock, sessionState } = vi.hoisted(() => ({
  refreshMock: vi.fn(),
  getSessionMock: vi.fn(),
  sessionState: { slackWebhookUrl: "", teamsWebhookUrl: "" },
}));

vi.mock("@/components/app-shell/AppShell", () => ({
  useAppSession: () => ({ ...sessionState, refreshSubscription: refreshMock }),
}));
vi.mock("@/lib/auth", () => ({ getSession: getSessionMock }));

import ChannelWebhookIntegration from "./ChannelWebhookIntegration";

const fetchMock = vi.fn();

beforeEach(() => {
  sessionState.slackWebhookUrl = "";
  sessionState.teamsWebhookUrl = "";
  refreshMock.mockReset().mockResolvedValue(undefined);
  getSessionMock.mockReset().mockResolvedValue({ access_token: "tok" });
  fetchMock.mockReset().mockResolvedValue({ ok: true, json: async () => ({ ok: true }) });
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

// The page also asks for failed alerts when a link is saved.
const posted = () => fetchMock.mock.calls.find(([, init]) => init.method === "POST")!;

function sentBody() {
  return JSON.parse(posted()[1].body);
}

describe("ChannelWebhookIntegration", () => {
  // Regression test: the dashboard's inline Slack/Teams forms wrote straight
  // to `subscriptions` from the browser, which migration 024 turned into a
  // silent zero-row no-op while the UI still said "Saved".
  it("saves Slack through the server route, not a browser-side table write", async () => {
    render(<ChannelWebhookIntegration provider="slack" />);
    fireEvent.change(screen.getByLabelText("Slack webhook URL"), { target: { value: "https://hooks.slack.com/services/T/B/x" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await screen.findByText(/Saved — alerts will post/);
    expect(fetchMock).toHaveBeenCalledWith(
      "/api/account/notification-webhooks",
      expect.objectContaining({ method: "POST", headers: expect.objectContaining({ Authorization: "Bearer tok" }) })
    );
    expect(sentBody()).toEqual({ slackWebhookUrl: "https://hooks.slack.com/services/T/B/x" });
    expect(refreshMock).toHaveBeenCalled();
  });

  it("sends Teams under its own field", async () => {
    render(<ChannelWebhookIntegration provider="teams" />);
    fireEvent.change(screen.getByLabelText("Microsoft Teams webhook URL"), { target: { value: "https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    expect(sentBody()).toEqual({ msTeamsWebhookUrl: "https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x" });
  });

  it("clears with null — the route's URL validation rejects an empty string", async () => {
    sessionState.slackWebhookUrl = "https://hooks.slack.com/services/old";
    render(<ChannelWebhookIntegration provider="slack" />);
    fireEvent.change(screen.getByLabelText("Slack webhook URL"), { target: { value: "   " } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await screen.findByText(/Removed/);
    expect(sentBody()).toEqual({ slackWebhookUrl: null });
  });

  it("prefills the currently saved URL", () => {
    sessionState.teamsWebhookUrl = "https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x";
    render(<ChannelWebhookIntegration provider="teams" />);
    expect(screen.getByLabelText("Microsoft Teams webhook URL")).toHaveValue("https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x");
  });

  it("shows the server's error and does not claim success", async () => {
    fetchMock.mockResolvedValue({ ok: false, status: 400, json: async () => ({ error: "slackWebhookUrl must be a hooks.slack.com https:// URL" }) });
    render(<ChannelWebhookIntegration provider="slack" />);
    fireEvent.change(screen.getByLabelText("Slack webhook URL"), { target: { value: "https://evil.example.com/hook" } });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    expect(await screen.findByRole("alert")).toHaveTextContent("must be a hooks.slack.com");
    expect(screen.queryByText(/Saved/)).not.toBeInTheDocument();
    expect(refreshMock).not.toHaveBeenCalled();
  });

  it("reports an expired session instead of sending an unauthenticated request", async () => {
    getSessionMock.mockResolvedValue(null);
    render(<ChannelWebhookIntegration provider="slack" />);
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("session has expired");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("sends a test to the saved channel and asks the customer to check it", async () => {
    sessionState.teamsWebhookUrl = "https://env1.aa.environment.api.powerplatform.com/powerautomate/automations/direct/workflows/abc/triggers/manual/paths/invoke?sig=x";
    render(<ChannelWebhookIntegration provider="teams" />);
    fireEvent.click(screen.getByRole("button", { name: "Send test" }));

    await screen.findByText(/Check that it appears in the channel/);
    expect(posted()[0]).toBe("/api/account/notification-test");
    expect(sentBody()).toEqual({ provider: "teams" });
  });

  it.each([
    [{ slack: 1 }, /1 alert is waiting/],
    [{ slack: 3 }, /3 alerts are waiting/],
  ])("says how many alerts are waiting (%o)", async (waiting, text) => {
    sessionState.slackWebhookUrl = "https://hooks.slack.com/services/T/B/x";
    fetchMock.mockResolvedValue({ ok: true, status: 200, json: async () => ({ failures: [{ channel: "slack", last_failed_at: "2027-01-02T10:00:00Z" }], waiting }) });
    render(<ChannelWebhookIntegration provider="slack" />);
    expect(await screen.findByText(text)).toHaveTextContent("for up to 3 days");
  });

  it("shows why a test failed", async () => {
    sessionState.slackWebhookUrl = "https://hooks.slack.com/services/T/B/x";
    fetchMock.mockResolvedValue({ ok: false, status: 502, json: async () => ({ error: "Slack didn't accept the test message." }) });
    render(<ChannelWebhookIntegration provider="slack" />);
    fireEvent.click(screen.getByRole("button", { name: "Send test" }));
    await screen.findByText("Slack didn't accept the test message.");
  });

  it.each([
    ["teams", "https://outlook.office.com/webhook/old", { msTeamsWebhookUrl: null }],
    ["slack", "https://hooks.slack.com/services/T/B/x", { slackWebhookUrl: null }],
  ] as const)("removes a saved %s channel once asked twice", async (provider, saved, want) => {
    if (provider === "teams") sessionState.teamsWebhookUrl = saved;
    else sessionState.slackWebhookUrl = saved;
    render(<ChannelWebhookIntegration provider={provider} />);
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    fireEvent.click(screen.getByRole("button", { name: "Keep it" }));
    expect(posted()).toBeUndefined();
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    fireEvent.click(screen.getByRole("button", { name: "Yes, remove" }));
    await screen.findByText(/Removed — this channel won't receive alerts/);
    expect(sentBody()).toEqual(want);
    expect(screen.getByLabelText(/webhook URL/)).toHaveValue("");
    expect(refreshMock).toHaveBeenCalled();
  });

  it("offers nothing to remove before a link is saved", () => {
    render(<ChannelWebhookIntegration provider="teams" />);
    expect(screen.queryByRole("button", { name: "Remove" })).toBeNull();
  });

  it("offers no test for an unsaved link", () => {
    render(<ChannelWebhookIntegration provider="teams" />);
    expect(screen.queryByRole("button", { name: "Send test" })).toBeNull();
  });

  it("warns about a saved link Microsoft has retired, and offers no test", () => {
    sessionState.teamsWebhookUrl = "https://outlook.office.com/webhook/old";
    render(<ChannelWebhookIntegration provider="teams" />);
    expect(screen.getByText(/Teams alerts aren't reaching you/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Send test" })).toBeNull();
  });

  it("warns when the last alert to this channel failed, until a test gets through", async () => {
    sessionState.slackWebhookUrl = "https://hooks.slack.com/services/T/B/x";
    fetchMock.mockResolvedValueOnce({ ok: true, json: async () => ({ failures: [{ channel: "slack", last_failed_at: "2026-12-25T10:00:00Z" }] }) });
    render(<ChannelWebhookIntegration provider="slack" />);
    await screen.findByText(/An alert on 25 Dec 2026/);
    fireEvent.click(screen.getByRole("button", { name: "Send test" }));
    await screen.findByText(/Test sent/);
    expect(screen.queryByText(/An alert on/)).toBeNull();
  });

  it("doesn't blame this channel for the other one's failure", async () => {
    sessionState.slackWebhookUrl = "https://hooks.slack.com/services/T/B/x";
    const json = vi.fn(async () => ({ failures: [{ channel: "teams", last_failed_at: "2026-12-25T10:00:00Z" }] }));
    fetchMock.mockResolvedValue({ ok: true, json });
    render(<ChannelWebhookIntegration provider="slack" />);
    await waitFor(() => expect(json).toHaveBeenCalled());
    expect(screen.queryByText(/An alert on/)).toBeNull();
  });
});
