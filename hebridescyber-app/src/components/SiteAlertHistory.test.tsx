import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";

vi.mock("@/lib/supabaseClient", () => ({ supabase: { auth: { getSession: async () => ({ data: { session: { access_token: "tok" } } }) } } }));
import SiteAlertHistory from "./SiteAlertHistory";

const answer = vi.fn();
const reply = (status: number, body: unknown) => answer.mockResolvedValue({ ok: status < 400, status, json: async () => body });
const open = () => (render(<SiteAlertHistory />), fireEvent.click(screen.getByRole("button", { name: "Show history" })));
beforeEach(() => void vi.stubGlobal("fetch", answer.mockReset()));
afterEach(() => void vi.unstubAllGlobals());

it("shows what was sent, where, and what didn't get through", async () => {
  const at = "2026-12-24T09:00:00Z";
  reply(200, {
    days: 90,
    entries: [
      { at, kind: "dns_changes", title: "DNS records changed for shop.test", sent: true, channels: ["email"], failed: ["slack"] },
      { at, kind: "certificates", title: "Cert", sent: false, channels: [], failed: ["email"] },
    ],
  });
  open();
  expect(await screen.findByText("DNS records changed for shop.test")).toBeInTheDocument();
  expect(screen.getByText("Sent by email. Not delivered by Slack.")).toBeInTheDocument();
  expect(screen.getByText("Not delivered by email.")).toBeInTheDocument();
  expect(answer).toHaveBeenCalledWith("/api/account/site-alert-history", { headers: { Authorization: "Bearer tok" } });
});

it("says when there were none, and doesn't say so when it couldn't look", async () => {
  reply(200, { days: 90, entries: [] });
  open();
  expect(await screen.findByText("No alerts in the last 90 days.")).toBeInTheDocument();
  reply(500, { error: "Could not load the alert history" });
  fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
  expect(await screen.findByRole("alert")).toHaveTextContent("Could not load the alert history");
  expect(screen.queryByText(/No alerts/)).toBeNull();
});
