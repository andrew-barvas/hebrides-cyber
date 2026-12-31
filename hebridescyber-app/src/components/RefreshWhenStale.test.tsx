import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, render } from "@testing-library/react";

const refresh = vi.hoisted(() => vi.fn());
vi.mock("next/navigation", () => ({ useRouter: () => ({ refresh }) }));
import RefreshWhenStale from "./RefreshWhenStale";

let state: DocumentVisibilityState = "visible";
const show = (next: DocumentVisibilityState) => {
  state = next;
  act(() => void document.dispatchEvent(new Event("visibilitychange")));
};
const wait = (minutes: number) => act(() => void vi.advanceTimersByTime(minutes * 60_000));

beforeEach(() => {
  vi.useFakeTimers();
  refresh.mockReset();
  state = "visible";
  vi.spyOn(document, "visibilityState", "get").mockImplementation(() => state);
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("RefreshWhenStale", () => {
  it("loads the page again when someone comes back to an old tab, once", () => {
    render(<RefreshWhenStale minutes={30} />);
    show("hidden");
    wait(3 * 24 * 60);
    expect(refresh).not.toHaveBeenCalled();
    show("visible");
    show("visible");
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it("leaves a page that is still fresh alone", () => {
    render(<RefreshWhenStale minutes={30} />);
    show("hidden");
    wait(10);
    show("visible");
    expect(refresh).not.toHaveBeenCalled();
  });

  it("keeps a page left open on screen up to date", () => {
    render(<RefreshWhenStale minutes={30} />);
    wait(36);
    expect(refresh).toHaveBeenCalledTimes(1);
  });

  it("stops when the page is left", () => {
    render(<RefreshWhenStale minutes={30} />).unmount();
    wait(120);
    show("visible");
    expect(refresh).not.toHaveBeenCalled();
  });
});
