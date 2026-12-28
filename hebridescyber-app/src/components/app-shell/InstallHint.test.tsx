import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { setOffer } from "@/lib/installOffer";
import InstallHint from "./InstallHint";
import InstallOffer from "./InstallOffer";

const agent = (ua: string) => vi.spyOn(navigator, "userAgent", "get").mockReturnValue(ua);
const IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X)";
let standalone = false;
let phone = true;

beforeEach(() => {
  localStorage.clear();
  standalone = false;
  phone = true;
  setOffer(null);
  vi.useFakeTimers();
  vi.stubGlobal("matchMedia", (q: string) => ({ matches: q.includes("standalone") ? standalone : phone }));
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const show = () => {
  const view = render(<><InstallOffer /><InstallHint /></>);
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

  it("keeps an offer that came before the dashboard opened, and across pages", () => {
    const { rerender } = render(<InstallOffer />);
    offer();
    rerender(<><InstallOffer /><InstallHint /></>);
    expect(screen.getByRole("button", { name: "Add" })).toBeTruthy();
    rerender(<InstallOffer />);
    rerender(<><InstallOffer /><InstallHint /></>);
    expect(screen.getByRole("button", { name: "Add" })).toBeTruthy();
  });

  it("leaves the browser's own prompt alone where our hint won't show", () => {
    phone = false;
    show();
    expect(offer().defaultPrevented).toBe(false);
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
