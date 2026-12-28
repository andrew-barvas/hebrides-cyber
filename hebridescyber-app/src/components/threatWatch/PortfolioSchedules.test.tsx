import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { PortfolioSchedules } from "./PortfolioSchedules";

const fetchMock = vi.fn();
let schedules: { status: number; body: unknown };
let options: { status: number; body: unknown };
const reply = (r: { status: number; body: unknown }) => ({ ok: r.status < 400, status: r.status, json: async () => r.body });

beforeEach(() => {
  schedules = { status: 200, body: { schedules: [{ id: "s1", format: "pdf", frequency: "weekly", recipients: ["boss@agency.test"], enabled: true, lastSent: null, nextDue: null }] } };
  options = { status: 200, body: { people: [{ id: "o", email: "boss@agency.test", role: "owner" }, { id: "u", email: "staff@agency.test", role: "developer" }] } };
  fetchMock.mockReset().mockImplementation(async (url: string, init?: { method?: string }) => {
    if (init?.method && init.method !== "GET") return reply({ status: 200, body: {} });
    return reply(String(url).includes("options") ? options : schedules);
  });
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
});

describe("PortfolioSchedules", () => {
  it("says it's internal, lists schedules, and sets one up to the account's people", async () => {
    render(<PortfolioSchedules token="tok" />);
    expect(await screen.findByText(/Internal: lists all your clients, not for sending to a client/)).toBeInTheDocument();
    expect(screen.getByText(/Weekly · PDF/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Pause" }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([, i]) => i?.method === "PATCH")).toBe(true));
    fireEvent.click(screen.getByLabelText("staff@agency.test"));
    fireEvent.click(screen.getByRole("button", { name: "Schedule it" }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([, i]) => i?.method === "POST")).toBe(true));
    expect(JSON.parse(fetchMock.mock.calls.find(([, i]) => i?.method === "POST")![1].body)).toEqual({ format: "pdf", frequency: "weekly", recipients: ["staff@agency.test"] });
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    await waitFor(() => expect(fetchMock.mock.calls.some(([, i]) => i?.method === "DELETE")).toBe(true));
  });

  it("says when it can't read the schedules or the people", async () => {
    options = { status: 500, body: {} };
    const { unmount } = render(<PortfolioSchedules token="tok" />);
    expect(await screen.findByText(/couldn't read who is on your account/)).toBeInTheDocument();
    unmount();
    schedules = { status: 500, body: { error: "Something went wrong." } };
    render(<PortfolioSchedules token="tok" />);
    expect(await screen.findByText("Something went wrong.")).toBeInTheDocument();
  });
});
