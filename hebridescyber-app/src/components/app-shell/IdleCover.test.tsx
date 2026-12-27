import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import IdleCover, { IDLE_MINUTES, isIdle, LAST_USED_KEY } from "./IdleCover";

const MIN = 60_000;
const start = Date.parse("2026-12-27T12:00:00Z");
const pass = (ms: number) => act(() => vi.advanceTimersByTime(ms));
const cover = () => screen.queryByRole("dialog", { name: "Dashboard hidden" });

beforeEach(() => {
  localStorage.clear();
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
