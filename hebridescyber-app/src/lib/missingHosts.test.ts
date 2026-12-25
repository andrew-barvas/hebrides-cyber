// @vitest-environment node
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { fakeDb } from "@/__tests__/helpers/fakeDb";

const h = vi.hoisted(() => ({ wants: true, deliver: vi.fn(), loadOwner: vi.fn() }));
vi.mock("./attackSurfaceMonitor", () => ({ loadOwner: h.loadOwner, deliverNotice: h.deliver }));

import { checkMissingHosts, inDns, missingHostsNotice, type HostLookup } from "./missingHosts";

const NOW = new Date("2026-12-20T12:00:00Z");
const hoursAgo = (n: number) => new Date(NOW.getTime() - n * 3_600_000).toISOString();
let db: ReturnType<typeof fakeDb>;
let answers: Record<string, Awaited<ReturnType<HostLookup>>>;
const lookup = vi.fn(async (host: string) => answers[host] ?? "yes");
const row = (id: string, over: object = {}) => ({ id, owner: "o1", hostname: `${id}.example`, review_state: "accepted", dns_answered_at: hoursAgo(500), missing_since: null, missing_notified_at: null, ...over });
const run = () => checkMissingHosts(db as unknown as SupabaseClient, "o1", { lookup, now: NOW });
const stored = (id: string) => db.tables.asset_inventory.find((r) => r.id === id)!;

beforeEach(() => {
  h.deliver.mockReset().mockResolvedValue({ delivered: true, errors: [] });
  h.loadOwner.mockReset().mockImplementation(async () => ({ owner: { ownerId: "o1" }, email: "a@b.example", wants: () => h.wants }));
  h.wants = true;
  answers = {};
  lookup.mockClear();
  db = fakeDb({ asset_inventory: [] });
});

describe("checkMissingHosts", () => {
  it("waits a day before saying a host is gone, then says so once", async () => {
    db.tables.asset_inventory = [row("shop")];
    answers["shop.example"] = "no";
    expect(await run()).toMatchObject({ reported: 0, failed: false });
    expect(stored("shop").missing_since).toBe(NOW.toISOString());

    stored("shop").missing_since = hoursAgo(23);
    await run();
    expect(h.deliver).not.toHaveBeenCalled();

    stored("shop").missing_since = hoursAgo(24);
    expect(await run()).toMatchObject({ reported: 1, failed: false });
    expect(h.deliver.mock.calls[0][3]).toMatchObject({ kind: "hosts_gone", title: "shop.example has disappeared" });
    await run();
    expect(h.deliver).toHaveBeenCalledTimes(1);
  });

  it("starts again when the host comes back", async () => {
    db.tables.asset_inventory = [row("shop", { missing_since: hoursAgo(48), missing_notified_at: hoursAgo(24) })];
    await run();
    expect(stored("shop")).toMatchObject({ missing_since: null, missing_notified_at: null, dns_answered_at: NOW.toISOString() });
  });

  it("never calls a host gone because a lookup failed", async () => {
    db.tables.asset_inventory = [row("a"), row("b", { missing_since: hoursAgo(48) })];
    answers = { "a.example": "unknown", "b.example": "unknown" };
    await run();
    expect(stored("a").missing_since).toBeNull();
    expect(stored("b").missing_since).toBe(hoursAgo(48));
    expect(h.deliver).not.toHaveBeenCalled();
  });

  it("doesn't miss a host it never saw", async () => {
    db.tables.asset_inventory = [row("old", { dns_answered_at: null })];
    answers["old.example"] = "no";
    await run();
    expect(stored("old").missing_since).toBeNull();
  });

  it("looks up only hosts the customer accepted, each once", async () => {
    db.tables.asset_inventory = [row("a"), row("a2", { hostname: "A.example." }), row("c", { review_state: "candidate" }), row("r", { review_state: "rejected" }), row("r2", { hostname: "r.example" }), row("w", { hostname: "*.example" }), row("x", { owner: "o2" })];
    await run();
    expect(lookup.mock.calls.map((c) => c[0])).toEqual(["a.example"]);
  });

  it("tries again when nothing took the alert", async () => {
    db.tables.asset_inventory = [row("shop", { missing_since: hoursAgo(30) })];
    answers["shop.example"] = "no";
    h.deliver.mockResolvedValue({ delivered: false, errors: ["email failed"] });
    expect(await run()).toMatchObject({ reported: 0, failed: true });
    expect(stored("shop").missing_notified_at).toBeNull();
    h.deliver.mockRejectedValue(new Error("boom"));
    expect(await run()).toMatchObject({ failed: true });
    expect(stored("shop").missing_notified_at).toBeNull();
  });

  it("doesn't lose an alert when the database fails around the send", async () => {
    db.tables.asset_inventory = [row("shop", { missing_since: hoursAgo(30) })];
    answers["shop.example"] = "no";
    h.deliver.mockImplementationOnce(async () => {
      db.failing.asset_inventory = { message: "down" };
      return { delivered: false, errors: ["down"] };
    });
    expect(await run()).toMatchObject({ failed: true });
    delete db.failing.asset_inventory;
    expect(await run()).toMatchObject({ reported: 1 });
  });

  it("keeps quiet for an account without the alert, and doesn't send it later", async () => {
    h.wants = false;
    db.tables.asset_inventory = [row("shop", { missing_since: hoursAgo(30) })];
    answers["shop.example"] = "no";
    await run();
    h.wants = true;
    await run();
    expect(h.deliver).not.toHaveBeenCalled();
  });

  it("does nothing before migration 136, and throws when the list can't be read", async () => {
    db.failing.asset_inventory = { code: "42703", message: "column does not exist" };
    expect(await run()).toMatchObject({ checked: 0, failed: false });
    db.failing.asset_inventory = { message: "down" };
    await expect(run()).rejects.toThrow("down");
  });
});

describe("inDns", () => {
  const fail = (code: string) => async () => Promise.reject(Object.assign(new Error(code), { code }));
  const resolver = (four: () => Promise<string[]>, six: () => Promise<string[]>) => ({ resolve4: four, resolve6: six });

  it("is yes with either kind of address, no only when the DNS says there is neither", async () => {
    expect(await inDns("h", resolver(async () => ["192.0.2.1"], fail("ETIMEOUT")))).toBe("yes");
    expect(await inDns("h", resolver(fail("ENODATA"), async () => ["2001:db8::1"]))).toBe("yes");
    expect(await inDns("h", resolver(fail("ENOTFOUND"), fail("ENODATA")))).toBe("no");
    expect(await inDns("h", resolver(fail("ENOTFOUND"), fail("ESERVFAIL")))).toBe("unknown");
    expect(await inDns("h", resolver(fail("ETIMEOUT"), fail("ETIMEOUT")))).toBe("unknown");
  });
});

describe("missingHostsNotice", () => {
  it("lists the hosts, safely, and says what to do", () => {
    const n = missingHostsNotice(Array.from({ length: 12 }, (_, i) => ({ host: `h${i}<b>.example`, since: hoursAgo(30) })), "https://site.example");
    expect(n.title).toBe("12 of your web addresses have disappeared");
    expect(n.html).toContain("h0&lt;b&gt;.example");
    expect(n.html).toContain("and 2 more");
    expect(n.dashboardUrl).toBe("https://site.example/dashboard/assets");
  });
});
