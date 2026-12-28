import { afterEach, describe, expect, it, vi } from "vitest";
import { renderHook, waitFor } from "@testing-library/react";
import { rightsFor } from "./accountRights";
import { useAccountRights } from "./useAccountRights";

const fetchMock = vi.fn();
vi.stubGlobal("fetch", fetchMock);
afterEach(() => {
  fetchMock.mockReset();
});

const answer = (accounts: object[]) => fetchMock.mockResolvedValue({ ok: true, json: async () => ({ accounts }) });

describe("what someone may do on an account", () => {
  it("is everything on their own, without asking", () => {
    const { result } = renderHook(() => useAccountRights("me", "me", "tok"));
    expect(result.current).toEqual({ state: "own", role: "owner", ownerEmail: null, ticketing: false, can: rightsFor("owner") });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("is their role's on a team's account, and nothing until that's known", async () => {
    answer([{ ownerId: "me", role: "owner", email: null, own: true }, { ownerId: "boss", role: "developer", email: "boss@example.test", own: false, ticketing: true }]);
    const { result } = renderHook(() => useAccountRights("boss", "me", "tok"));
    expect(result.current.can).toEqual(rightsFor(null));
    await waitFor(() => expect(result.current).toEqual({ state: "shared", role: "developer", ownerEmail: "boss@example.test", ticketing: true, can: rightsFor("developer") }));
    expect(fetchMock).toHaveBeenCalledWith("/api/findings/accounts", { headers: { Authorization: "Bearer tok" } });
  });

  it.each([
    ["the lookup fails", () => fetchMock.mockResolvedValue({ ok: false, json: async () => ({}) })],
    ["the network is down", () => fetchMock.mockRejectedValue(new Error("offline"))],
    ["they're no longer on the team", () => answer([{ ownerId: "me", role: "owner", email: null, own: true }])],
  ])("is nothing, and says it's unknown, when %s", async (_why, arrange) => {
    arrange();
    const { result } = renderHook(() => useAccountRights("boss", "me", "tok"));
    await waitFor(() => expect(result.current.state).toBe("unknown"));
    expect(result.current.can).toEqual(rightsFor(null));
  });
});
