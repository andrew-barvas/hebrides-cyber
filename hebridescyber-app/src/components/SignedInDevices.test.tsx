// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import SignedInDevices from "./SignedInDevices";

const row = (id: string, device: string | null, current = false) => ({ id, device, signed_in: "2026-12-20T09:00:00Z", last_active: "2026-12-26T09:00:00Z", two_step: current, current });
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status });
const fetchMock = vi.fn();
let rows = [row("a", "Chrome on Windows", true), row("b", "Safari on iPhone"), row("c", null)];
beforeEach(() => {
  vi.stubGlobal("fetch", fetchMock);
  fetchMock.mockReset().mockImplementation(async (_url: string, init?: RequestInit) => {
    if (init?.method !== "DELETE") return json({ sessions: rows });
    const { session } = JSON.parse(String(init.body)) as { session?: string };
    rows = rows.filter((r) => (session ? r.id !== session : r.current));
    return json({ ended: 1 });
  });
  rows = [row("a", "Chrome on Windows", true), row("b", "Safari on iPhone"), row("c", null)];
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

it("lists the sign-ins, and won't offer to end this one", async () => {
  render(<SignedInDevices token="tok" />);
  expect((await screen.findByText("This device")).parentElement).toHaveTextContent("Chrome on Windows");
  expect(screen.getByText("Browser not known yet")).toBeTruthy();
  expect(screen.getAllByRole("button", { name: /^Sign out (Safari|Browser)/ })).toHaveLength(2);
  expect(screen.queryByRole("button", { name: /Sign out Chrome/ })).toBeNull();
});

it("ends one, then everything else", async () => {
  render(<SignedInDevices token="tok" />);
  fireEvent.click(await screen.findByRole("button", { name: /Sign out Safari/ }));
  await waitFor(() => expect(screen.queryByText("Safari on iPhone")).toBeNull());
  expect(screen.getByRole("status")).toHaveTextContent("Signed out.");
  cleanup();
  rows = [row("a", "Chrome on Windows", true), row("b", "Safari on iPhone"), row("c", null)];
  render(<SignedInDevices token="tok" />);
  fireEvent.click(await screen.findByRole("button", { name: "Sign out everywhere else" }));
  expect(await screen.findByText("Signed out everywhere else.")).toBeTruthy();
  expect(fetchMock.mock.calls.filter((c) => c[1]?.method === "DELETE").map((c) => JSON.parse(c[1].body))).toEqual([{ session: "b" }, { others: true }]);
});

it("says when it couldn't load or sign out", async () => {
  fetchMock.mockImplementation(async (_u: string, init?: RequestInit) => (init?.method === "DELETE" ? json({ error: "That sign-in has already ended." }, 404) : json({ sessions: rows })));
  render(<SignedInDevices token="tok" />);
  fireEvent.click(await screen.findByRole("button", { name: /Sign out Safari/ }));
  expect(await screen.findByRole("alert")).toHaveTextContent("already ended");
  cleanup();
  fetchMock.mockRejectedValue(new Error("offline"));
  render(<SignedInDevices token="tok" />);
  expect(await screen.findByRole("alert")).toHaveTextContent("couldn't load");
});
