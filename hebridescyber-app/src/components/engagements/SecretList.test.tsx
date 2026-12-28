import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { SHOW_SECONDS, SecretList } from "./SecretList";

const entry = (over: object = {}) => ({ id: "s1", kind: "found" as const, host: "a.example", label: "Admin page", created_at: "2026-12-20T00:00:00Z", erased_at: null, ...over });
beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

it("shows a value only when asked, and hides it again after a minute", async () => {
  const onOpen = vi.fn().mockResolvedValue({ username: "root", secret: "Winter2026!" });
  render(<SecretList secrets={[entry()]} busy={false} canOpen={() => true} onOpen={onOpen} onErase={vi.fn()} />);
  expect(screen.queryByText("Winter2026!")).not.toBeInTheDocument();
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "Show Admin page" }));
  });
  expect(screen.getByText("Winter2026!")).toBeInTheDocument();
  act(() => {
    vi.advanceTimersByTime(SHOW_SECONDS * 1000);
  });
  expect(screen.queryByText("Winter2026!")).not.toBeInTheDocument();
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "Show Admin page" }));
  });
  fireEvent.click(screen.getByRole("button", { name: "Hide" }));
  expect(screen.queryByText("Winter2026!")).not.toBeInTheDocument();
});

it("erases after confirming, and offers nothing on one already erased or not theirs to open", async () => {
  const onErase = vi.fn().mockResolvedValue(undefined);
  render(<SecretList secrets={[entry({ kind: "for_testing" }), entry({ id: "s2", label: "Old", erased_at: "2026-12-21T00:00:00Z" })]} busy={false} canOpen={(s) => s.kind === "found"} onOpen={vi.fn()} onErase={onErase} />);
  expect(screen.queryByRole("button", { name: /^Show/ })).not.toBeInTheDocument();
  expect(screen.getByText(/erased 2026-12-21/)).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Erase Admin page" }));
  fireEvent.click(screen.getByRole("button", { name: "Keep it" }));
  fireEvent.click(screen.getByRole("button", { name: "Erase Admin page" }));
  await act(async () => {
    fireEvent.click(screen.getByRole("button", { name: "Yes, erase it" }));
  });
  expect(onErase).toHaveBeenCalledExactlyOnceWith("s1");
});
