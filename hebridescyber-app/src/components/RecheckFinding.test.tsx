import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen } from "@testing-library/react";
import RecheckFinding from "./RecheckFinding";

const json = (status: number, body: unknown) => ({ ok: status < 400, status, json: async () => body });
let post: unknown;
let outcomes: string[];
let fetchMock: ReturnType<typeof vi.fn>;

beforeEach(() => {
  vi.useFakeTimers();
  post = json(202, { scanId: "new-scan" });
  outcomes = ["fixed"];
  fetchMock = vi.fn(async (_url: string, init?: { method?: string }) => (init?.method === "POST" ? post : json(200, { outcome: outcomes.length > 1 ? outcomes.shift() : outcomes[0] })));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

async function press(props: Partial<React.ComponentProps<typeof RecheckFinding>> = {}, ms = 0) {
  const view = render(<RecheckFinding scanId="scan-1" token="t" checkId="headers.hsts" by="quick" {...props} />);
  fireEvent.click(screen.getByRole("button"));
  await act(() => vi.advanceTimersByTimeAsync(ms));
  return view;
}

describe("RecheckFinding", () => {
  it("says a full scan is what it takes, before it's pressed", () => {
    render(<RecheckFinding scanId="scan-1" token="t" checkId="x" by="full" />);
    expect(screen.getByRole("button", { name: "Check it's fixed (full scan)" })).toBeInTheDocument();
  });

  it("waits for a running check, then gives its answer", async () => {
    outcomes = ["running", "still_present"];
    await press({}, 4_000);
    expect(screen.getByText(/Still present as of just now/)).toBeInTheDocument();
  });

  it("never calls it fixed when the check didn't run", async () => {
    outcomes = ["not_checked"];
    await press();
    expect(screen.getByText(/That doesn't mean it's fixed/)).toBeInTheDocument();
    expect(screen.queryByText(/confirmed/)).toBeNull();
  });

  it("says it's still checking when it takes longer than we wait", async () => {
    outcomes = ["running"];
    await press({}, 46 * 4_000);
    expect(screen.getByText(/Still checking/)).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
  });

  it("says a full scan is queued when that's what the server chose", async () => {
    post = json(202, { scanId: null, mode: "full" });
    await press({ by: "full" });
    expect(screen.getByText(/A full scan of this site is queued/)).toBeInTheDocument();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("shows the server's reason and lets you try again", async () => {
    post = json(429, { error: "You've used today's ten deep rechecks." });
    await press();
    expect(screen.getByText("You've used today's ten deep rechecks.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Try again" })).toBeInTheDocument();
  });

  it("copes with an error that isn't JSON", async () => {
    post = { ok: false, status: 502, json: async () => Promise.reject(new SyntaxError("Unexpected token <")) };
    await press();
    expect(screen.getByText("Could not start the recheck. Try again shortly.")).toBeInTheDocument();
  });

  it("stops asking once it's off the page", async () => {
    outcomes = ["running"];
    const { unmount } = await press();
    unmount();
    const asked = fetchMock.mock.calls.length;
    await vi.advanceTimersByTimeAsync(60_000);
    expect(fetchMock.mock.calls.length).toBe(asked);
  });
});
