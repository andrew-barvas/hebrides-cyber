import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MessageThread } from "./MessageThread";

const fetchMock = vi.fn();
let data: { messages: object[]; alerts: object[]; chatAlerts: boolean; closed: boolean };
let refuse: string | null;
beforeEach(() => {
  refuse = null;
  data = { messages: [], alerts: [], chatAlerts: false, closed: false };
  fetchMock.mockReset().mockImplementation(async (_u: string, init?: RequestInit) => (init?.method === "POST" ? { ok: !refuse, json: async () => ({ error: refuse }) } : { ok: true, json: async () => data }));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => vi.unstubAllGlobals());
const posted = () => fetchMock.mock.calls.filter((c) => c[1]?.method === "POST").map((c) => JSON.parse(String(c[1].body)));
const msg = (over: object) => ({ id: "m1", from_team: true, body: "We've started on the shop.", created_at: "2026-12-20T09:00:00Z", read_at: null, ...over });

it("sends a message, keeps it on a refusal, and clears it once sent", async () => {
  render(<MessageThread engagementId="e1" accessToken="t" />);
  const box = await screen.findByLabelText("Message the testing team");
  fireEvent.change(box, { target: { value: "The shop is slow" } });
  refuse = "Too busy";
  fireEvent.click(screen.getByRole("button", { name: "Send message" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Too busy");
  expect(box).toHaveValue("The shop is slow");
  refuse = null;
  fireEvent.click(screen.getByRole("button", { name: "Send message" }));
  await waitFor(() => expect(box).toHaveValue(""));
  expect(posted().at(-1)).toEqual({ action: "send", body: "The shop is slow" });
});

it("marks what it showed as read, and shows who wrote what", async () => {
  data.messages = [msg({}), msg({ id: "m2", from_team: false, body: "Thanks", read_at: "2026-12-20T10:00:00Z" })];
  render(<MessageThread engagementId="e1" accessToken="t" />);
  expect(await screen.findByText(/^Testing team/)).toBeInTheDocument();
  expect(screen.getByText(/^You .* read$/)).toBeInTheDocument();
  await waitFor(() => expect(posted()).toEqual([{ action: "read", upTo: "2026-12-20T09:00:00Z" }]));
});

it("marks a reply that arrives during the visit as read too", async () => {
  data.messages = [msg({})];
  render(<MessageThread engagementId="e1" accessToken="t" />);
  await waitFor(() => expect(posted()).toHaveLength(1));
  data.messages = [msg({ read_at: "2026-12-20T09:01:00Z" }), msg({ id: "m3", body: "One more thing", created_at: "2026-12-20T09:05:00Z" })];
  fireEvent.change(screen.getByLabelText("Message the testing team"), { target: { value: "Thanks" } });
  fireEvent.click(screen.getByRole("button", { name: "Send message" }));
  await waitFor(() => expect(posted().at(-1)).toEqual({ action: "read", upTo: "2026-12-20T09:05:00Z" }));
});

it("takes no message once the conversation is closed", async () => {
  data.closed = true;
  render(<MessageThread engagementId="e1" accessToken="t" />);
  expect(await screen.findByText(/conversation is closed/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Send message" })).not.toBeInTheDocument();
});

it("lets the customer choose chat alerts, and says what that gives away", async () => {
  data.alerts = [{ event: "testing_started", sent_to: ["email"], created_at: "2026-12-20T09:00:00Z" }];
  render(<MessageThread engagementId="e1" accessToken="t" />);
  expect(await screen.findByText(/Testing started, .* by email/)).toBeInTheDocument();
  expect(screen.getByText(/whether your team notices the test/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("checkbox"));
  await waitFor(() => expect(posted()).toEqual([{ action: "chat_alerts", on: true }]));
});

it("tells our team when an alert reached nobody, and leaves the choice alone", async () => {
  data.alerts = [{ event: "critical_finding", sent_to: [], created_at: "2026-12-20T09:00:00Z" }];
  render(<MessageThread engagementId="e1" accessToken="t" asTeam />);
  expect(await screen.findByText(/not delivered: tell them yourself/)).toBeInTheDocument();
  expect(screen.queryByRole("checkbox")).not.toBeInTheDocument();
});

it("says when it can't load", async () => {
  fetchMock.mockRejectedValue(new Error("offline"));
  render(<MessageThread engagementId="e1" accessToken="t" />);
  expect(await screen.findByText(/couldn't be loaded/)).toBeInTheDocument();
});
