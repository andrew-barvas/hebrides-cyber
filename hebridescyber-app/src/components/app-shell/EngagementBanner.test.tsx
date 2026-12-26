import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { EngagementBanner, showTestingLink, useEngagements } from "./EngagementBanner";

const row = (state: string, over: Record<string, unknown> = {}) => ({ id: "e1", reference: "ENG-1", customer_name: null, state, window_start: null, window_end: null, expires_at: null, created_at: "2026-12-01T00:00:00Z", aborted_at: null, closed_at: null, ...over });

const fetchMock = vi.fn();
const answer = (engagements: unknown[]) => fetchMock.mockResolvedValueOnce({ ok: true, json: async () => ({ engagements }) });

function Shell({ token = "t", pathname = "/dashboard" }: { token?: string; pathname?: string }) {
  const engagements = useEngagements(token, pathname);
  return (
    <>
      <p data-testid="link">{String(showTestingLink(engagements))}</p>
      <EngagementBanner engagements={engagements} pathname={pathname} />
    </>
  );
}

beforeEach(() => {
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("reaching the stop button", () => {
  it.each(["authorised", "in_window"])("while testing is %s, every page links straight to it", async (state) => {
    answer([row("closed", { id: "old" }), row(state)]);
    render(<Shell />);
    expect(await screen.findByRole("link", { name: /stop button/ })).toHaveAttribute("href", "/dashboard/engagements/e1");
    expect(screen.getByText(/ENG-1/)).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledWith("/api/engagements", { headers: { Authorization: "Bearer t" } });
  });

  it("links to the list when more than one is open", async () => {
    answer([row("authorised"), row("in_window", { id: "e2", reference: "ENG-2" })]);
    render(<Shell />);
    expect(await screen.findByRole("link", { name: /stop buttons/ })).toHaveAttribute("href", "/dashboard/engagements");
  });

  it.each(["booked", "scoped", "reported", "closed", "aborted"])("a %s engagement has the menu link but no banner: nothing can be running", async (state) => {
    answer([row(state)]);
    render(<Shell />);
    await waitFor(() => expect(screen.getByTestId("link")).toHaveTextContent("true"));
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
  });

  it("leaves the banner off the engagement's own page, which has the button", async () => {
    answer([row("in_window")]);
    render(<Shell pathname="/dashboard/engagements/e1" />);
    await waitFor(() => expect(screen.getByTestId("link")).toHaveTextContent("true"));
    expect(screen.queryByRole("link")).not.toBeInTheDocument();
  });

  it("shows nothing to someone with no engagements, and doesn't ask again on each page", async () => {
    answer([]);
    const { rerender } = render(<Shell />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    rerender(<Shell pathname="/dashboard/scans" />);
    expect(screen.getByTestId("link")).toHaveTextContent("false");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("keeps the menu link when the list can't be read, so a fault never hides the way to stop", async () => {
    fetchMock.mockResolvedValueOnce({ ok: false, json: async () => ({}) });
    render(<Shell />);
    await waitFor(() => expect(screen.getByTestId("link")).toHaveTextContent("true"));
  });

  it("drops the banner on the next page once testing is stopped, and keeps it if that read fails", async () => {
    answer([row("in_window")]);
    const { rerender } = render(<Shell />);
    await screen.findByRole("link", { name: /stop button/ });
    fetchMock.mockRejectedValueOnce(new Error("offline"));
    rerender(<Shell pathname="/dashboard/scans" />);
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(2));
    expect(screen.getByRole("link", { name: /stop button/ })).toBeInTheDocument();
    answer([row("aborted")]);
    rerender(<Shell pathname="/dashboard/assets" />);
    await waitFor(() => expect(screen.queryByRole("link")).not.toBeInTheDocument());
  });
});
