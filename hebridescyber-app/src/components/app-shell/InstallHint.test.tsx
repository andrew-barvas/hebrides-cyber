import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import InstallHint from "./InstallHint";

const agent = (ua: string) => vi.spyOn(navigator, "userAgent", "get").mockReturnValue(ua);
const IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X)";
let standalone = false;

beforeEach(() => {
  localStorage.clear();
  standalone = false;
  vi.useFakeTimers();
  vi.stubGlobal("matchMedia", () => ({ matches: standalone }));
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const show = () => {
  const view = render(<InstallHint />);
  act(() => void vi.runAllTimers());
  return view;
};
const offer = () => {
  const event = Object.assign(new Event("beforeinstallprompt", { cancelable: true }), { prompt: vi.fn(async () => undefined) });
  act(() => void window.dispatchEvent(event));
  return event;
};

describe("InstallHint", () => {
  it("waits for Android to say it can be installed, then asks once", () => {
    show();
    expect(screen.queryByRole("region")).toBeNull();
    const event = offer();
    expect(event.defaultPrevented).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    expect(event.prompt).toHaveBeenCalledOnce();
    expect(screen.queryByRole("region")).toBeNull();
  });

  it("tells an iPhone the two taps, and stays away once dismissed", () => {
    agent(IPHONE);
    const first = show();
    expect(screen.getByText(/tap Share, then Add to Home Screen/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Add" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Don't show this again" }));
    expect(screen.queryByRole("region")).toBeNull();
    first.unmount();
    show();
    expect(screen.queryByRole("region")).toBeNull();
  });

  it("says nothing when it is already on the home screen", () => {
    agent(IPHONE);
    standalone = true;
    show();
    offer();
    expect(screen.queryByRole("region")).toBeNull();
  });
});
