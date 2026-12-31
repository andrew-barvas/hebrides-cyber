// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { act, renderHook, waitFor } from "@testing-library/react";
import { useUnreadNotices } from "./useUnreadNotices";

const fetchMock = vi.fn();
const answer = (unread: unknown) => ({ ok: true, json: async () => ({ unread }) });
beforeEach(() => {
  fetchMock.mockReset().mockResolvedValue(answer(3));
  vi.stubGlobal("fetch", fetchMock);
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

it("asks once signed in, and at most once a minute", async () => {
  const now = vi.spyOn(Date, "now").mockReturnValue(1_000_000);
  const { result, rerender } = renderHook(({ token, path }: { token?: string; path: string }) => useUnreadNotices(token, path), { initialProps: { path: "/a" } as { token?: string; path: string } });
  expect(fetchMock).not.toHaveBeenCalled();
  rerender({ token: "t", path: "/a" });
  await waitFor(() => expect(result.current.unread).toBe(3));
  rerender({ token: "t", path: "/b" });
  act(() => void window.dispatchEvent(new Event("focus")));
  expect(fetchMock).toHaveBeenCalledOnce();
  now.mockReturnValue(1_061_000);
  fetchMock.mockResolvedValue(answer(4));
  act(() => void window.dispatchEvent(new Event("focus")));
  await waitFor(() => expect(result.current.unread).toBe(4));
});

it("asks at once when told to, and keeps the last count when it can't be read", async () => {
  const { result } = renderHook(() => useUnreadNotices("t", "/a"));
  await waitFor(() => expect(result.current.unread).toBe(3));
  for (const bad of [Promise.reject(new Error("offline")), Promise.resolve({ ok: false }), Promise.resolve(answer(undefined))]) {
    fetchMock.mockReturnValueOnce(bad);
    await act(async () => result.current.refreshNotices());
  }
  expect(fetchMock).toHaveBeenCalledTimes(4);
  expect(result.current.unread).toBe(3);
});
