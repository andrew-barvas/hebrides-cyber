// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { isDomainVerified, isDomainVerifiedByOwner } from "../ownership";
import { ownershipState, type KnownSites, type OwnershipMark } from "./ownershipState";
import { loadKnownSites, loadOffLimits, refusalText, siteMark } from "./ownershipStore";
import { ownershipConditions } from "./service";
import { assetEditSchema } from "./edit";

const client = (db: ReturnType<typeof fakeDb>) => db as unknown as SupabaseClient;
const NOW = new Date("2026-12-27T12:00:00Z");
const URL_ = "https://shop.example/";
const asset = (id: string, asset_key: string, ownership_mark: OwnershipMark | null, owner = "o1") => ({ id, owner, kind: "web_host", asset_key, ownership_mark });
const proof = (id: string, domain: string, expires_at: string | null = "2099-01-01T00:00:00Z") => ({ id, owner: "o1", domain, verified_at: "2026-12-01T00:00:00Z", expires_at });

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});

describe("whose a site is", () => {
  const sites: KnownSites = { proved: new Set(["proved.example"]), named: new Set(["proved.example", "lapsed.example"]) };

  it.each([
    ["proved.example", null, "confirmed"],
    ["proved.example", "ours", "confirmed"],
    ["proved.example", "third_party", "third_party"],
    ["proved.example", "excluded", "excluded"],
    ["lapsed.example", null, "ours"],
    ["found.example", null, "undecided"],
    ["found.example", "ours", "ours"],
  ] as const)("%s marked %s is %s", (host, mark, state) => {
    expect(ownershipState(host, mark, sites)).toBe(state);
  });

  it("can't be set to proved by hand", () => {
    expect(assetEditSchema.safeParse({ ownership_mark: "confirmed" }).success).toBe(false);
    expect(assetEditSchema.safeParse({ ownership_mark: null }).success).toBe(false);
  });

  it("falls back from proved to ours when the proof ends", async () => {
    const db = fakeDb({ verifications: [proof("1", "a.example"), proof("2", "b.example", "2026-12-26T00:00:00Z")], monitored_targets: [{ id: "t", owner: "o1", target_url: "https://C.example/x" }] });
    const read = await loadKnownSites(client(db), "o1", NOW);
    if (!read.ok) throw new Error("unreadable");
    expect(["a.example", "b.example", "c.example", "d.example"].map((h) => ownershipState(h, null, read.sites))).toEqual(["confirmed", "ours", "ours", "undecided"]);
  });

  it("filters the list by the same rules", () => {
    expect(ownershipConditions("excluded", sites)).toEqual({ mark: "excluded" });
    expect(ownershipConditions("confirmed", sites)).toEqual({ or: "ownership_mark.is.null,ownership_mark.eq.ours", in: ["proved.example"] });
    expect(ownershipConditions("undecided", sites)).toEqual({ mark: null, notIn: ["proved.example", "lapsed.example"] });
    expect(ownershipConditions("ours", sites)).toEqual({ or: 'ownership_mark.eq.ours,and(ownership_mark.is.null,asset_key.in.("proved.example","lapsed.example"))', notIn: ["proved.example"] });
  });
});

describe("the check every scan goes through", () => {
  const db = (mark: OwnershipMark | null, over: { admin?: boolean; proved?: boolean } = {}) =>
    fakeDb({ users: [{ id: "o1", is_admin: over.admin ?? false }], verifications: over.proved === false ? [] : [proof("1", "shop.example")], assets: [asset("a", "shop.example", mark)] });

  it.each([
    [null, true],
    ["ours", true],
    ["third_party", false],
    ["excluded", false],
  ] as const)("a proved site marked %s may be tested: %s", async (mark, allowed) => {
    expect(await isDomainVerified(client(db(mark)), "o1", URL_)).toBe(allowed);
    expect(await isDomainVerifiedByOwner(client(db(mark)), "o1", URL_)).toBe(allowed);
  });

  it("never lets a mark stand in for proof", async () => {
    expect(await isDomainVerified(client(db("ours", { proved: false })), "o1", URL_)).toBe(false);
  });

  it("holds for an admin too", async () => {
    expect(await isDomainVerified(client(db("excluded", { admin: true })), "o1", URL_)).toBe(false);
    expect(await isDomainVerified(client(db(null, { admin: true, proved: false })), "o1", URL_)).toBe(true);
  });

  it("refuses when the mark can't be read, and works before the migration", async () => {
    const down = db(null);
    down.failing.assets = { message: "down" };
    expect(await isDomainVerified(client(down), "o1", URL_)).toBe(false);
    expect(await siteMark(client(down), "o1", URL_)).toBe("error");
    expect((await loadOffLimits(client(down), "o1")).ok).toBe(false);
    down.failing.assets = { code: "42703", message: "column does not exist" };
    expect(await isDomainVerified(client(down), "o1", URL_)).toBe(true);
    expect(await loadOffLimits(client(down), "o1")).toEqual({ ok: true, rows: [] });
  });

  it("only follows this account's own mark on this exact host", async () => {
    const other = fakeDb({ users: [], verifications: [proof("1", "shop.example")], assets: [asset("a", "shop.example", "excluded", "o2"), asset("b", "www.shop.example", "excluded")] });
    expect(await isDomainVerified(client(other), "o1", URL_)).toBe(true);
  });

  it("says why", async () => {
    expect(await refusalText(client(db("excluded")), "o1", URL_, "Verify it.")).toMatch(/leave alone/);
    expect(await refusalText(client(db("third_party")), "o1", URL_, "Verify it.")).toMatch(/someone else's/);
    expect(await refusalText(client(db(null)), "o1", URL_, "Verify it.")).toBe("Verify it.");
  });
});
