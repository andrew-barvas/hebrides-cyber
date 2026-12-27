// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { decideHosts, loadHostReview, loadReviewRows } from "./hostReview";
import { reviewedRecon } from "./scanners";
import type { ReconResult } from "./scanners/recon";

const client = (db: ReturnType<typeof fakeDb>) => db as unknown as SupabaseClient;
const host = (id: string, hostname: string, review_state: string, over: object = {}) => ({ id, owner: "o1", hostname, kind: "subdomain", review_state, notified_at: null, ...over });
const now = new Date("2026-12-24T10:00:00Z");
const rowsOf = async (db: ReturnType<typeof fakeDb>, ids: string[]) => {
  const r = await loadReviewRows(client(db), ids);
  if (!r.ok) throw new Error(r.error);
  return r.rows;
};

beforeEach(() => {
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});

describe("what a scan may do with a found host", () => {
  const db = () => fakeDb({ asset_inventory: [host("1", "mine.example", "accepted"), host("2", "New.example", "candidate"), host("3", "Not-Mine.example", "rejected"), host("4", "mine.example", "rejected", { owner: "o2" })] });

  it("tells accepted, waiting and rejected apart, for this account only", async () => {
    const r = (await loadHostReview(client(db()), "o1"))!;
    expect([r.isAccepted("MINE.example."), r.isRejected("mine.example")]).toEqual([true, false]);
    expect([r.isAccepted("new.example"), r.isRejected("new.example")]).toEqual([false, false]);
    expect([r.isAccepted("not-mine.example"), r.isRejected("not-mine.example")]).toEqual([false, true]);
    expect(r.isAccepted("never-seen.example")).toBe(false);
  });

  it("is null when unreadable, and changes nothing before the migration", async () => {
    const down = db();
    down.failing.asset_inventory = { message: "down" };
    expect(await loadHostReview(client(down), "o1")).toBeNull();
    down.failing.asset_inventory = { code: "42703", message: "column does not exist" };
    const r = (await loadHostReview(client(down), "o1"))!;
    expect([r.isAccepted("x"), r.isRejected("x")]).toEqual([true, false]);
  });

  it("drops rejected hosts from the certificate records, and treats an unreadable decision as a failed lookup", async () => {
    const recon = { status: "checked", ip: null, shodan: null, subdomains: [{ name: "mine.example" }, { name: "not-mine.example" }], incompleteChecks: ["recon.shodan-cves"] } as unknown as ReconResult;
    const review = await loadHostReview(client(db()), "o1");
    expect(reviewedRecon(recon, review)).toMatchObject({ subdomains: [{ name: "mine.example" }] });
    expect(reviewedRecon(recon, null)).toMatchObject({ subdomains: [], ctLookupFailed: true, incompleteChecks: ["recon.shodan-cves", "recon.subdomains-found"] });
    expect(reviewedRecon(recon, undefined)).toBe(recon);
    const failed = { status: "error", note: "x" } as ReconResult;
    expect(reviewedRecon(failed, null)).toBe(failed);
  });
});

describe("a decision", () => {
  const seeded = () =>
    fakeDb({
      asset_inventory: [host("1", "a.example", "candidate"), host("2", "b.example", "candidate"), host("3", "example", "accepted", { kind: "domain" })],
      monitored_targets: [{ id: "t1", owner: "o1", target_url: "https://b.example/" }],
      assets: [{ id: "as1", owner: "o1", kind: "web_host", asset_key: "a.example", status: "active" }],
    });

  it("to reject stops the new-host alert and retires it in the register; accepting brings it back", async () => {
    const db = seeded();
    expect(await decideHosts(client(db), "o1", await rowsOf(db, ["1"]), "rejected", "u1", now)).toEqual({ ok: true, hosts: ["a.example"] });
    expect(db.tables.asset_inventory[0]).toMatchObject({ review_state: "rejected", notified_at: now.toISOString() });
    expect(db.tables.assets[0]).toMatchObject({ status: "retired", retired_by: "u1" });
    await decideHosts(client(db), "o1", await rowsOf(db, ["1"]), "accepted", "u1", now);
    expect(db.tables.asset_inventory[0].review_state).toBe("accepted");
    expect(db.tables.assets[0]).toMatchObject({ status: "active", retired_at: null });
    expect(db.tables.asset_events.map((e) => [e.from_value, e.to_value, e.detail])).toEqual([["active", "retired", { review: "rejected" }], ["retired", "active", { review: "accepted" }]]);
  });

  it("to accept a new host leaves an asset someone retired alone", async () => {
    const db = seeded();
    db.tables.assets[0].status = "retired";
    await decideHosts(client(db), "o1", await rowsOf(db, ["1"]), "accepted", "u1", now);
    expect(db.tables.assets[0].status).toBe("retired");
  });

  it("can't reject a site being scanned or monitored", async () => {
    const db = seeded();
    expect(await decideHosts(client(db), "o1", await rowsOf(db, ["1", "2"]), "rejected", "u1", now)).toMatchObject({ ok: false, status: 409, error: expect.stringContaining("b.example") });
    expect(await decideHosts(client(db), "o1", await rowsOf(db, ["3"]), "rejected", "u1", now)).toMatchObject({ ok: false, status: 409 });
    expect(db.tables.asset_inventory.map((r) => r.review_state)).toEqual(["candidate", "candidate", "accepted"]);
  });

  it("fails when it can't be saved, with nothing changed when it's the asset's own mark", async () => {
    const db = seeded();
    const rows = await rowsOf(db, ["1"]);
    db.failing.monitored_targets = { message: "down" };
    expect(await decideHosts(client(db), "o1", rows, "rejected", "u1", now)).toMatchObject({ ok: false, status: 500 });
    db.failing = { assets: { message: "down" } };
    // Scans read the mark on the asset too, so a decision that only half-saved must not look saved (UP-02).
    const before = JSON.stringify(db.tables.asset_inventory);
    expect(await decideHosts(client(db), "o1", rows, "rejected", "u1", now)).toMatchObject({ ok: false, status: 500 });
    expect(JSON.stringify(db.tables.asset_inventory)).toBe(before);
    db.failing = { asset_inventory: { message: "down" } };
    expect(await decideHosts(client(db), "o1", rows, "accepted", "u1", now)).toMatchObject({ ok: false, status: 500 });
    expect((await loadReviewRows(client(db), ["1"])).ok).toBe(false);
  });
});

describe("the asset list's mark", () => {
  const asset = (id: string, asset_key: string, ownership_mark: string | null) => ({ id, owner: "o1", kind: "web_host", asset_key, ownership_mark, status: "active" });

  it("is followed where it is stricter than the found-hosts list", async () => {
    const db = fakeDb({
      asset_inventory: [host("1", "a.example", "accepted"), host("2", "b.example", "accepted"), host("3", "c.example", "third_party")],
      assets: [asset("a", "a.example", "excluded"), asset("b", "b.example", "third_party"), asset("d", "unlisted.example", "excluded")],
    });
    const r = (await loadHostReview(client(db), "o1"))!;
    expect(["a.example", "b.example", "c.example", "unlisted.example"].map((h) => [r.isAccepted(h), r.isRejected(h)])).toEqual([[false, true], [false, false], [false, false], [false, true]]);
    db.failing.assets = { message: "down" };
    expect(await loadHostReview(client(db), "o1")).toBeNull();
  });

  it.each([
    ["accepted", "ours"],
    ["rejected", "excluded"],
    ["third_party", "third_party"],
  ] as const)("a host decided as %s is marked %s", async (decision, mark) => {
    const db = fakeDb({ asset_inventory: [host("1", "a.example", "candidate")], monitored_targets: [], assets: [asset("a", "a.example", null)] });
    expect((await decideHosts(client(db), "o1", await rowsOf(db, ["1"]), decision, "u1", now)).ok).toBe(true);
    expect(db.tables.asset_inventory[0].review_state).toBe(decision);
    expect(db.tables.assets[0]).toMatchObject({ ownership_mark: mark, ownership_set_by: "u1", ownership_set_at: now.toISOString() });
  });

  it("that can't be saved fails the decision and leaves it as it was", async () => {
    const db = fakeDb({ asset_inventory: [host("1", "a.example", "candidate")], monitored_targets: [], assets: [] });
    const rows = await rowsOf(db, ["1"]);
    db.failing.assets = { message: "down" };
    expect(await decideHosts(client(db), "o1", rows, "accepted", "u1", now)).toMatchObject({ ok: false, status: 500 });
    expect(db.tables.asset_inventory[0].review_state).toBe("candidate");
  });
});
