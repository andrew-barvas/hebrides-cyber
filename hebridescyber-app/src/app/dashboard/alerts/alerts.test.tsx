import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";

const { session } = vi.hoisted(() => ({ session: { plan: "pro", accessToken: "tok", email: "owner@example.test" } }));
vi.mock("@/components/app-shell/AppShell", () => ({ useAppSession: () => session }));

import AlertsPage from "./page";

const fetchMock = vi.fn();
const row = (title: string) => within(screen.getByRole("heading", { level: 3, name: title }).closest("li")!);

beforeEach(() => {
  session.plan = "pro";
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("Alerts page", () => {
  it("shows each switch as it is saved", async () => {
    fetchMock.mockResolvedValue({ ok: true, json: async () => ({ notify_email: false, notify_weekly_fix: true, alerts_off: ["certificates"] }) });
    render(<AlertsPage />);
    expect(await row("Scan finished").findByText("Off")).toBeInTheDocument();
    expect(row("Scan failed").getByText("Off")).toBeInTheDocument();
    expect(row("One thing to fix").getByText("On")).toBeInTheDocument();
    expect(row("Certificate").getByText("Off")).toBeInTheDocument();
    expect(row("New web address").getByText("On")).toBeInTheDocument();
    expect(row("Certificate").getByRole("link", { name: "Change: Certificate" })).toHaveAttribute("href", "/dashboard/integrations#alerts");
  });

  it("says which can't be switched off, with nothing to press", () => {
    fetchMock.mockReturnValue(new Promise(() => {}));
    render(<AlertsPage />);
    expect(row("Your plan").getByText("Always sent")).toBeInTheDocument();
    expect(row("Your plan").queryByRole("link")).not.toBeInTheDocument();
  });

  it("never guesses On or Off when the switches can't be read", async () => {
    fetchMock.mockResolvedValue({ ok: false });
    render(<AlertsPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't read your switches");
    expect(screen.queryByText("On")).not.toBeInTheDocument();
    expect(screen.queryByText("Off")).not.toBeInTheDocument();
  });

  it("doesn't call paid alerts On for a free account", () => {
    session.plan = "none";
    render(<AlertsPage />);
    expect(row("Scan finished").getByText("On paid plans")).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
