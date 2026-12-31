import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { Pause } from "@/lib/engagementPauseRules";
import { PauseTesting } from "./PauseTesting";

const answer = (ok: boolean, body: object) => vi.fn(async () => ({ ok, json: async () => body }) as Response);
const onDone = vi.fn();
const show = (as: "customer" | "admin" | "tester", pauses: Pause[] = []) => render(<PauseTesting engagementId="e1" accessToken="t" pauses={pauses} as={as} onDone={onDone} />);
const by = (side: Pause["by"], reason: string | null = null): Pause => ({ by: side, at: "2026-12-20T09:00:00Z", reason });
const press = (name: string) => fireEvent.click(screen.getByRole("button", { name }));

afterEach(() => {
  vi.unstubAllGlobals();
  onDone.mockReset();
});

describe("pausing", () => {
  it("says what it does first, then sends the reason", async () => {
    const fetched = answer(true, { pauses: [by("customer")] });
    vi.stubGlobal("fetch", fetched);
    show("customer");
    press("Pause testing");
    expect(screen.getByText(/the agreed dates don't move/)).toBeInTheDocument();
    expect(fetched).not.toHaveBeenCalled();
    fireEvent.change(screen.getByLabelText("Reason (optional)"), { target: { value: " Release day " } });
    press("Yes, pause testing");
    await waitFor(() => expect(onDone).toHaveBeenCalledWith(expect.stringContaining("Testing is paused.")));
    const [url, init] = fetched.mock.calls[0] as unknown as [string, RequestInit];
    expect([url, init.method, init.body]).toEqual(["/api/engagements/e1/pause", "POST", JSON.stringify({ reason: "Release day" })]);
  });

  it("never suggests it worked when it didn't", async () => {
    vi.stubGlobal("fetch", answer(false, { error: "Not now." }));
    show("customer");
    press("Pause testing");
    press("Yes, pause testing");
    expect(await screen.findByRole("alert")).toHaveTextContent("Not now. Testing isn't paused. Try again, or stop it.");
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new Error("offline"))));
    press("Yes, pause testing");
    await waitFor(() => expect(screen.getByRole("alert")).toHaveTextContent("It didn't go through. Testing isn't paused."));
    expect(onDone).not.toHaveBeenCalled();
  });
});

describe("restarting", () => {
  it.each([
    [{ pauses: [], testingNow: { allowed: true } }, "Testing may run again"],
    [{ pauses: [], testingNow: { allowed: false, why: "Outside the agreed window" } }, "Testing still can't run now: Outside the agreed window."],
    [{ pauses: [by("team")], testingNow: null }, "so it stays paused"],
  ])("says what is true after it", async (body, text) => {
    const fetched = answer(true, body);
    vi.stubGlobal("fetch", fetched);
    show("customer", [by("customer", "Release day")]);
    expect(screen.getByText(/You paused testing on .*: Release day/)).toBeInTheDocument();
    press("Restart testing");
    await waitFor(() => expect(onDone).toHaveBeenCalledWith(expect.stringContaining(text)));
    // It names the pause it was showing, so it can't lift a newer one.
    expect((fetched.mock.calls[0] as unknown as [string])[0]).toBe("/api/engagements/e1/pause?seen=2026-12-20T09%3A00%3A00Z");
  });

  it("offers nobody a restart they can't do", () => {
    const { unmount } = show("customer", [by("team")]);
    expect(screen.getByText(/Only we can lift this one/)).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: "Restart testing" })).toBeNull();
    expect(screen.getByRole("button", { name: "Pause testing" })).toBeInTheDocument();
    unmount();
    show("tester", [by("team")]);
    expect(screen.getByText(/Only an admin can restart it/)).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
  });
});
