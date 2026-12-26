import { beforeEach, afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
vi.mock("@/lib/auth", () => ({ getSession: vi.fn().mockResolvedValue({ access_token: "tok" }) }));
import { PausedSites } from "./PausedSites";

const SITES = [
  { id: "a", target_url: "https://a.example", paused: false },
  { id: "b", target_url: "https://b.example", paused: true },
];
const fetchMock = vi.fn();
const saved = vi.fn();
beforeEach(() => {
  fetchMock.mockReset().mockResolvedValue(new Response("{}", { status: 200 }));
  saved.mockReset().mockResolvedValue(undefined);
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("PausedSites", () => {
  it("swaps which site runs, and only saves the number the plan covers", async () => {
    render(<PausedSites sites={SITES} places={1} onSaved={saved} />);
    const save = screen.getByRole("button", { name: "Save choice" });
    expect(screen.getByLabelText("https://a.example")).toBeChecked();
    fireEvent.click(screen.getByLabelText("https://b.example"));
    expect(save).toBeDisabled();
    fireEvent.click(screen.getByLabelText("https://a.example"));
    fireEvent.click(save);
    await waitFor(() => expect(saved).toHaveBeenCalled());
    expect(fetchMock.mock.calls[0][0]).toBe("/api/account/monitored-sites");
    expect(JSON.parse(fetchMock.mock.calls[0][1].body)).toEqual({ keep: ["b"] });
  });

  it("says when it didn't save", async () => {
    fetchMock.mockResolvedValue(new Response(JSON.stringify({ error: "Couldn't save which sites to scan." }), { status: 500 }));
    render(<PausedSites sites={SITES} places={1} onSaved={saved} />);
    fireEvent.click(screen.getByRole("button", { name: "Save choice" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't save which sites to scan.");
    expect(saved).not.toHaveBeenCalled();
  });
});
