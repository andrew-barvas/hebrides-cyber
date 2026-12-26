import { renderHook, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { SCAN_ACTIONS } from "./scanRights";

const m = vi.hoisted(() => ({ scan: vi.fn(), fetch: vi.fn() }));
vi.mock("./supabaseClient", () => ({ supabase: { from: () => ({ select: () => ({ eq: (_c: string, id: string) => ({ maybeSingle: () => m.scan(id) }) }) }) } }));
import { useScanRights } from "./useScanRights";

beforeEach(() => {
  m.scan.mockReset().mockResolvedValue({ data: { owner: "boss" }, error: null });
  m.fetch.mockReset().mockResolvedValue({ ok: true, json: async () => ({ role: "developer", ownerEmail: null, ticketing: true, actions: ["replay"] }) });
  vi.stubGlobal("fetch", m.fetch);
});
afterEach(() => {
  vi.unstubAllGlobals();
});
const allowed = (may: (a: (typeof SCAN_ACTIONS)[number]) => boolean) => SCAN_ACTIONS.filter(may);

it("offers nothing until it knows, then everything on your own scan without asking the server", async () => {
  m.scan.mockResolvedValue({ data: { owner: "me" }, error: null });
  const { result } = renderHook(() => useScanRights("s1", "me", "tok"));
  expect(allowed(result.current.may)).toEqual([]);
  await waitFor(() => expect(result.current.state.kind).toBe("own"));
  expect(allowed(result.current.may)).toEqual(SCAN_ACTIONS);
  expect(m.fetch).not.toHaveBeenCalled();
});

it("offers what the server lists on someone else's", async () => {
  const { result } = renderHook(() => useScanRights("s1", "me", "tok"));
  await waitFor(() => expect(result.current.state.kind).toBe("shared"));
  expect(allowed(result.current.may)).toEqual(["replay"]);
});

it("offers nothing on someone else's when the server can't say", async () => {
  m.fetch.mockResolvedValue({ ok: false });
  const { result } = renderHook(() => useScanRights("s1", "me", "tok"));
  await waitFor(() => expect(result.current.state.kind).toBe("unknown"));
  expect(allowed(result.current.may)).toEqual([]);
});

it("keeps your own buttons when whose scan it is couldn't be read", async () => {
  m.scan.mockResolvedValue({ data: null, error: { message: "down" } });
  const { result } = renderHook(() => useScanRights("s1", "me", "tok"));
  await waitFor(() => expect(result.current.state.kind).toBe("own"));
});

it("starts again for another scan, rather than carrying rights over", async () => {
  m.scan.mockImplementation(async (id: string) => ({ data: { owner: id === "s1" ? "me" : "boss" }, error: null }));
  const { result, rerender } = renderHook(({ id }) => useScanRights(id, "me", "tok"), { initialProps: { id: "s1" } });
  await waitFor(() => expect(result.current.state.kind).toBe("own"));
  rerender({ id: "s2" });
  expect(result.current.state.kind).toBe("loading");
  await waitFor(() => expect(result.current.state.kind).toBe("shared"));
});
