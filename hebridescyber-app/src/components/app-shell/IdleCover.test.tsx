import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setIdleSignOut } from "@/lib/idleSignOut";
import IdleCover, { IDLE_MINUTES, isIdle, LAST_USED_KEY } from "./IdleCover";

const auth = vi.hoisted(() => ({ endIdleSignIn: vi.fn(), signOutHere: vi.fn() }));
vi.mock("@/lib/auth", () => auth);

const MIN = 60_000;
const start = Date.parse("2026-12-27T12:00:00Z");
const pass = (ms: number) => act(() => vi.advanceTimersByTime(ms));
const cover = () => screen.queryByRole("dialog", { name: "Dashboard hidden" });

beforeEach(() => {
  localStorage.clear();
  auth.endIdleSignIn.mockReset().mockResolvedValue(false);
  auth.signOutHere.mockReset().mockResolvedValue(undefined);
  vi.useFakeTimers({ now: start });
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("IdleCover", () => {
  it("covers the page after the time is up, and shows it again on a press", () => {
    render(<IdleCover />);
    pass((IDLE_MINUTES - 1) * MIN);
    expect(cover()).toBeNull();
    pass(MIN);
    expect(cover()).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Show my dashboard" }));
    expect(cover()).toBeNull();
    pass((IDLE_MINUTES - 1) * MIN);
    expect(cover()).toBeNull();
  });

  it("keeps the keyboard, screen readers and the printer off what it covers, and gives focus back", () => {
    const { container } = render(
      <>
        <input aria-label="note" />
        <IdleCover />
      </>
    );
    screen.getByLabelText("note").focus();
    pass(IDLE_MINUTES * MIN);
    expect(screen.getByRole("button", { name: "Show my dashboard" })).toHaveFocus();
    expect(container).toHaveAttribute("inert");
    expect(container).toHaveClass("print:hidden");
    expect(cover()).not.toHaveAttribute("inert");
    fireEvent.click(screen.getByRole("button", { name: "Show my dashboard" }));
    expect(container).not.toHaveAttribute("inert");
    expect(container).not.toHaveClass("print:hidden");
    expect(screen.getByLabelText("note")).toHaveFocus();
  });

  it("stays open while it is used", () => {
    render(<IdleCover />);
    for (let i = 0; i < 6; i++) {
      pass(10 * MIN);
      fireEvent.keyDown(window, { key: "a" });
    }
    expect(cover()).toBeNull();
  });

  it("covers a device that slept, and the touch that wakes it doesn't count", () => {
    render(<IdleCover />);
    vi.setSystemTime(start + 60 * MIN);
    fireEvent.pointerDown(window);
    expect(cover()).toBeInTheDocument();
    fireEvent.pointerMove(window);
    expect(cover()).toBeInTheDocument();
  });

  it("covers it when the device comes back to the page", () => {
    render(<IdleCover />);
    vi.setSystemTime(start + 60 * MIN);
    act(() => void document.dispatchEvent(new Event("visibilitychange")));
    expect(cover()).toBeInTheDocument();
  });

  it("counts use in another tab, and uncovers with it", () => {
    render(<IdleCover />);
    pass(10 * MIN);
    localStorage.setItem(LAST_USED_KEY, String(Date.now()));
    pass(10 * MIN);
    expect(cover()).toBeNull();
    pass(10 * MIN);
    expect(cover()).toBeInTheDocument();
    localStorage.setItem(LAST_USED_KEY, String(Date.now()));
    act(() => void window.dispatchEvent(new Event("storage")));
    expect(cover()).toBeNull();
  });

  it("covers it when the clock goes back, rather than wait for it to catch up", () => {
    expect([isIdle(start, start - 2 * MIN), isIdle(start, start - 1000), isIdle(start, start + MIN)]).toEqual([true, false, false]);
    render(<IdleCover />);
    vi.setSystemTime(start - 24 * 60 * MIN);
    act(() => void window.dispatchEvent(new Event("focus")));
    expect(cover()).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Show my dashboard" }));
    pass(MIN);
    expect(cover()).toBeNull();
  });

  it("works with storage switched off, and tidies up after itself", () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => { throw new Error("off"); });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new Error("off"); });
    const { unmount } = render(<IdleCover />);
    pass(IDLE_MINUTES * MIN);
    expect(cover()).toBeInTheDocument();
    unmount();
    // Only a repeating timer is still there after a minute.
    pass(MIN);
    expect(vi.getTimerCount()).toBe(0);
  });
});

describe("when the person chose to be signed out as well", () => {
  const replace = vi.fn();
  const settle = () => act(async () => void (await vi.advanceTimersByTimeAsync(0)));
  beforeEach(() => {
    replace.mockReset();
    vi.stubGlobal("location", { pathname: "/dashboard/findings", search: "?state=open", replace });
    setIdleSignOut(30);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });
  const left = "/login?ended=idle&redirect=%2Fdashboard%2Ffindings%3Fstate%3Dopen";

  it("hides the page first, then ends the sign-in and leaves", async () => {
    render(<IdleCover />);
    await settle();
    pass(15 * MIN);
    expect(screen.getByRole("button", { name: "Show my dashboard" })).toBeInTheDocument();
    expect(auth.signOutHere).not.toHaveBeenCalled();
    pass(15 * MIN);
    expect(auth.signOutHere).toHaveBeenCalledTimes(1);
    // Nothing to press while it goes.
    expect(cover()).toBeInTheDocument();
    expect(screen.queryByRole("button")).toBeNull();
    await settle();
    expect(replace).toHaveBeenCalledExactlyOnceWith(left);
  });

  it("does it on the touch that wakes a device, and leaves even if signing out hangs", async () => {
    auth.signOutHere.mockReturnValue(new Promise(() => undefined));
    render(<IdleCover />);
    await settle();
    vi.setSystemTime(start + 60 * MIN);
    fireEvent.pointerDown(window);
    expect(auth.signOutHere).toHaveBeenCalledTimes(1);
    expect(replace).not.toHaveBeenCalled();
    await act(async () => void (await vi.advanceTimersByTimeAsync(5_000)));
    expect(replace).toHaveBeenCalledExactlyOnceWith(left);
  });

  it("stays signed in while it is used, here or in another tab", async () => {
    render(<IdleCover />);
    await settle();
    for (let i = 0; i < 4; i++) {
      pass(20 * MIN);
      localStorage.setItem(LAST_USED_KEY, String(Date.now()));
    }
    expect(auth.signOutHere).not.toHaveBeenCalled();
  });

  it("doesn't count opening a page as a use until it has asked", async () => {
    localStorage.setItem(LAST_USED_KEY, String(start - 60 * MIN));
    auth.endIdleSignIn.mockResolvedValue(true);
    render(<IdleCover />);
    fireEvent.pointerDown(window);
    expect(localStorage.getItem(LAST_USED_KEY)).toBe(String(start - 60 * MIN));
    await settle();
    expect(replace).toHaveBeenCalledExactlyOnceWith(left);
  });

  it("still covers the page when it couldn't ask", async () => {
    auth.endIdleSignIn.mockRejectedValue(new Error("offline"));
    render(<IdleCover />);
    await settle();
    pass(15 * MIN);
    expect(cover()).toBeInTheDocument();
  });
});
