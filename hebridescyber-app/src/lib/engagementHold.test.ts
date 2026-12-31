import { describe, it, expect } from "vitest";
import { activeToolsHold, pausedHosts, unlinkedAuthorizationHold } from "./engagementHold";
import { memoryDb } from "./threatWatch/testDb";

const HOST = "shop.example.com";
type Eng = { id: string; state: string; included?: boolean; owner?: string; host?: string; aborted_at?: string | null; created_at?: string; removed_at?: string | null; customer_paused_at?: string; team_paused_at?: string };

function db(...list: Eng[]) {
  return memoryDb({
    engagements: list.map((e) => ({ id: e.id, owner: e.owner ?? "o1", state: e.state, aborted_at: e.aborted_at ?? null, created_at: e.created_at ?? "2026-11-01T00:00:00Z", customer_paused_at: e.customer_paused_at ?? null, team_paused_at: e.team_paused_at ?? null })),
    engagement_scope_hosts: list.map((e) => ({ id: `s-${e.id}`, engagement_id: e.id, owner: e.owner ?? "o1", host: e.host ?? HOST, included: e.included ?? true, removed_at: e.removed_at ?? null })),
  });
}
const STOPPED: Eng = { id: "e1", state: "aborted", aborted_at: "2026-11-05T00:00:00Z" };

describe("unlinkedAuthorizationHold", () => {
  it.each(["booked", "scoped", "authorised", "in_window", "reported"])("holds a host in a %s engagement", async (state) => {
    expect(await unlinkedAuthorizationHold(db({ id: "e1", state }).client, "o1", HOST)).toEqual({ reason: "open", engagementId: "e1", state });
  });

  it("holds a host in a stopped engagement, and one an open engagement leaves out", async () => {
    expect(await unlinkedAuthorizationHold(db(STOPPED).client, "o1", HOST)).toEqual({ reason: "stopped", engagementId: "e1", state: "aborted" });
    expect(await unlinkedAuthorizationHold(db({ id: "e1", state: "scoped", included: false }).client, "o1", HOST)).toMatchObject({ reason: "excluded" });
  });

  it.each([
    ["there is no engagement", []],
    ["the engagement is closed", [{ id: "e1", state: "closed" }]],
    ["it is on another host", [{ id: "e1", state: "in_window", host: "api.example.com" }]],
    ["it is another customer's", [{ id: "e1", state: "in_window", owner: "o2" }]],
    ["the host was taken off the list", [{ id: "e1", state: "scoped", removed_at: "2026-11-02T00:00:00Z" }]],
  ])("doesn't hold when %s", async (_why, list) => {
    expect(await unlinkedAuthorizationHold(db(...(list as Eng[])).client, "o1", HOST)).toBeNull();
  });

  it.each(["engagement_scope_hosts", "engagements"])("holds when %s can't be read", async (table) => {
    const d = db({ id: "e1", state: "closed" });
    d.fail({ table, op: "select", message: "down" });
    expect(await unlinkedAuthorizationHold(d.client, "o1", HOST)).toEqual({ reason: "unreadable", engagementId: null, state: null });
  });

  it("holds when an engagement the list names isn't there, or the client throws", async () => {
    const d = db({ id: "e1", state: "closed" });
    d.tables.engagements = [];
    expect(await unlinkedAuthorizationHold(d.client, "o1", HOST)).toMatchObject({ reason: "unreadable" });
    expect(await unlinkedAuthorizationHold({} as never, "o1", HOST)).toMatchObject({ reason: "unreadable" });
  });
});

describe("a paused engagement", () => {
  const AT = "2026-11-06T00:00:00Z";
  it.each([["the customer", { customer_paused_at: AT }], ["us", { team_paused_at: AT }]])("holds every tool that sends test input, when paused by %s", async (_who, pause) => {
    for (const state of ["authorised", "in_window"]) {
      const d = db({ id: "e1", state, ...pause }).client;
      expect(await activeToolsHold(d, "o1", HOST)).toEqual({ reason: "paused", engagementId: "e1", state });
      expect(await unlinkedAuthorizationHold(d, "o1", HOST)).toMatchObject({ reason: "paused" });
    }
  });

  it("holds nothing once the test is over, or on a host it doesn't name", async () => {
    expect(await activeToolsHold(db({ id: "e1", state: "closed", team_paused_at: AT }).client, "o1", HOST)).toBeNull();
    expect(await activeToolsHold(db({ id: "e1", state: "in_window", team_paused_at: AT, host: "api.example.com" }).client, "o1", HOST)).toBeNull();
  });
});

describe("pausedHosts", () => {
  it("names the systems in this owner's paused tests, and no others", async () => {
    const at = "2026-12-20T00:00:00Z";
    const d = db(
      { id: "e1", state: "in_window", customer_paused_at: at },
      { id: "e2", state: "authorised", team_paused_at: at, host: "b.example.com" },
      { id: "e3", state: "in_window", host: "running.example.com" },
      { id: "e4", state: "closed", team_paused_at: at, host: "over.example.com" },
      { id: "e5", state: "in_window", team_paused_at: at, host: "left-out.example.com", included: false },
      { id: "e6", state: "in_window", team_paused_at: at, host: "theirs.example.com", owner: "o2" },
    );
    expect([...(await pausedHosts(d.client, "o1"))!].sort()).toEqual(["b.example.com", HOST]);
  });
  it.each(["engagement_scope_hosts", "engagements"])("is null when %s can't be read", async (table) => {
    const d = db({ id: "e1", state: "in_window", team_paused_at: "2026-12-20T00:00:00Z" });
    d.fail({ table, op: "select", message: "down" });
    expect(await pausedHosts(d.client, "o1")).toBeNull();
  });
});

describe("activeToolsHold", () => {
  it("holds a host left out of an open engagement or named in a stopped one, whichever way", async () => {
    expect(await activeToolsHold(db({ id: "e1", state: "in_window", included: false }).client, "o1", HOST)).toMatchObject({ reason: "excluded", engagementId: "e1" });
    expect(await activeToolsHold(db(STOPPED).client, "o1", HOST)).toMatchObject({ reason: "stopped" });
    expect(await activeToolsHold(db({ ...STOPPED, included: false }).client, "o1", HOST)).toMatchObject({ reason: "stopped" });
  });

  it("doesn't hold a host an open engagement includes, or one left out of a closed one", async () => {
    expect(await activeToolsHold(db({ id: "e1", state: "in_window" }).client, "o1", HOST)).toBeNull();
    expect(await activeToolsHold(db({ id: "e1", state: "closed", included: false }).client, "o1", HOST)).toBeNull();
  });

  it("holds when it can't be read", async () => {
    const d = db();
    d.fail({ table: "engagement_scope_hosts", op: "select", message: "down" });
    expect(await activeToolsHold(d.client, "o1", HOST)).toMatchObject({ reason: "unreadable" });
  });
});

describe("when a stop is over", () => {
  const later = (over: Partial<Eng>): Eng => ({ id: "e2", state: "authorised", created_at: "2026-11-10T00:00:00Z", ...over });

  it.each(["authorised", "in_window", "reported", "closed"])("is once a later engagement that includes the host has been signed (%s)", async (state) => {
    expect(await activeToolsHold(db(STOPPED, later({ state })).client, "o1", HOST)).toBeNull();
  });

  it.each([
    ["isn't signed yet", later({ state: "scoped" })],
    ["was made before the stop", later({ created_at: "2026-11-04T00:00:00Z" })],
    ["leaves the host out", later({ state: "closed", included: false })],
    ["was itself stopped", later({ state: "aborted", aborted_at: "2026-11-12T00:00:00Z" })],
  ])("isn't when the later one %s", async (_why, e) => {
    expect(await activeToolsHold(db(STOPPED, e).client, "o1", HOST)).toMatchObject({ reason: "stopped" });
  });

  it("isn't when we don't know when it was stopped", async () => {
    expect(await activeToolsHold(db({ ...STOPPED, aborted_at: null }, later({})).client, "o1", HOST)).toMatchObject({ reason: "stopped", engagementId: "e1" });
  });
});
