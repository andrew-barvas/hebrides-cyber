import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { idleSignOutMinutes } from "@/lib/idleSignOut";
import IdleSignOut from "./IdleSignOut";

beforeEach(() => localStorage.clear());
afterEach(() => {
  vi.restoreAllMocks();
});
const box = () => screen.getByLabelText("Sign out of this browser after");

describe("IdleSignOut", () => {
  it("is off to begin with, and keeps what is chosen", () => {
    const { unmount } = render(<IdleSignOut />);
    expect(box()).toHaveDisplayValue("Never: only hide the dashboard");
    fireEvent.change(box(), { target: { value: "60" } });
    expect(screen.getByRole("status")).toHaveTextContent("Saved for this browser.");
    expect(idleSignOutMinutes()).toBe(60);
    unmount();
    render(<IdleSignOut />);
    expect(box()).toHaveDisplayValue("1 hour without use");
    fireEvent.change(box(), { target: { value: "" } });
    expect(idleSignOutMinutes()).toBeNull();
  });

  it("doesn't say it is saved when the browser refused", () => {
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("blocked");
    });
    render(<IdleSignOut />);
    fireEvent.change(box(), { target: { value: "30" } });
    expect(screen.getByRole("alert")).toHaveTextContent("wouldn't save");
    expect(box()).toHaveDisplayValue("Never: only hide the dashboard");
  });
});
