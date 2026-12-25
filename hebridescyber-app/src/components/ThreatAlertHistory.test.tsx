import { afterEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import ThreatAlertHistory from "./ThreatAlertHistory";

const entry = (over: object) => ({ at: "2026-12-20T10:00:00Z", threat: { slug: "big-flaw", name: "Big flaw" }, state: "sent", route: "urgent", channels: ["email", "slack"], assets: 2, ...over });
const answer = (ok: boolean, body: unknown) => vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok, json: async () => body }));
const show = () => {
  render(<ThreatAlertHistory token="t" />);
  fireEvent.click(screen.getByRole("button", { name: "Show history" }));
};
afterEach(() => {
  vi.unstubAllGlobals();
});

it("shows what was sent, by which channel, and what wasn't delivered", async () => {
  answer(true, { days: 90, entries: [entry({ threat: null, state: "failed", channels: [], assets: 1 }), entry({})] });
  show();
  expect(await screen.findByRole("link", { name: "Big flaw" })).toHaveAttribute("href", "/dashboard/threats/big-flaw");
  expect(screen.getByText(/by Email, Slack · Exposed, urgent · 2 assets/)).toBeInTheDocument();
  expect(screen.getByText("Not fully delivered: we stopped trying")).toBeInTheDocument();
  expect(screen.getByText("A threat we've since removed")).toBeInTheDocument();
});

it("says so when there have been none", async () => {
  answer(true, { days: 90, entries: [] });
  show();
  expect(await screen.findByText("No alerts in the last 90 days.")).toBeInTheDocument();
});

it("shows a failure as a failure, not as no alerts", async () => {
  answer(false, { error: "Could not load the alert history" });
  show();
  expect(await screen.findByRole("alert")).toHaveTextContent("Could not load the alert history");
  expect(screen.queryByText(/No alerts/)).not.toBeInTheDocument();
});
