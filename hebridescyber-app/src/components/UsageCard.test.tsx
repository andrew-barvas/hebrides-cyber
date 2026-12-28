import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import UsageCard from "./UsageCard";

const fetchMock = vi.fn();
const USAGE = {
  sites: { count: 2, allowed: 3 },
  devices: 5,
  months: [
    { month: "2026-12", scans: 1204, scanSeconds: 12_000, apiCalls: 0, aiCalls: 3 },
    { month: "2026-11", scans: 30, scanSeconds: 60, apiCalls: null, aiCalls: null },
  ],
  callsCountedFrom: "2026-12-28T09:00:00Z",
};
const cells = (name: string) => [...screen.getByRole("rowheader", { name }).parentElement!.querySelectorAll("td")].map((c) => c.textContent);

beforeEach(() => {
  vi.stubGlobal("fetch", fetchMock.mockReset());
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("UsageCard", () => {
  it("shows both months, and says when calls weren't counted", async () => {
    fetchMock.mockResolvedValue(Response.json(USAGE));
    render(<UsageCard token="t" />);
    expect(await screen.findByText("2 of 3")).toBeInTheDocument();
    expect(cells("Scans")).toEqual(["1,204", "30"]);
    expect(cells("Scan time")).toEqual(["3 h 20 min", "1 min"]);
    expect(cells("API calls")).toEqual(["0", "Not counted"]);
    expect(cells("AI calls")).toEqual(["3", "Not counted"]);
    expect(screen.getByText(/counted since 28 December 2026/)).toBeInTheDocument();
  });

  it("shows a plain count when no plan sets a limit", async () => {
    fetchMock.mockResolvedValue(Response.json({ ...USAGE, sites: { count: 0, allowed: 0 }, callsCountedFrom: null }));
    render(<UsageCard token="t" />);
    expect((await screen.findByText("Monitored websites")).nextSibling).toHaveTextContent(/^0$/);
    expect(screen.queryByText(/counted since/)).toBeNull();
  });

  it.each([["an error", () => fetchMock.mockResolvedValue(new Response("{}", { status: 500 }))], ["no connection", () => fetchMock.mockRejectedValue(new Error("offline"))]])("says so on %s, with no figures", async (_n, arrange) => {
    arrange();
    render(<UsageCard token="t" />);
    expect(await screen.findByRole("alert")).toHaveTextContent("couldn't load your usage");
    expect(screen.queryByRole("table")).toBeNull();
  });
});
