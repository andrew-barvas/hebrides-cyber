import { describe, expect, it } from "vitest";
import { memoryDb } from "../threatWatch/testDb";
import { checkOwner, forgetOldChecks, loadCleanDays } from "./compareStore";

const NOW = new Date("2027-01-10T04:00:00.000Z");
const old = "2027-01-02T04:00:00.000Z";
const owner = { ownerId: "o1", isAdmin: false, status: "active", plan: "pro", slackWebhookUrl: null, teamsWebhookUrl: null };

const seed = () =>
  memoryDb({
    assets: [{ id: "r1", owner: "o1", kind: "web_host", asset_key: "a.test", label: "a.test", status: "active", status_reason: "seen", last_seen_at: old }],
    asset_sources: [{ id: "s1", owner: "o1", asset_id: "r1", source: "scan_inventory", source_id: "i1", first_linked_at: old, last_seen_at: old, removed_at: null }],
    asset_inventory: [{ id: "i1", owner: "o1", hostname: "a.test", review_state: "accepted" }],
    threat_assets: [{ id: "t1", owner: "o1", kind: "web_host", asset_key: "a.test", register_asset_id: "r1" }],
    scans: [], scan_jobs: [], threat_rechecks: [], exposure_rechecks: [], asset_list_checks: [],
  });

describe("checkOwner", () => {
  it("records both lists for the day, once however often it runs", async () => {
    const db = seed();
    for (let i = 0; i < 2; i++) expect(await checkOwner(db.client, "o1", owner, NOW)).toMatchObject([{ list: "estate_map", ok: true, unexplained: 0 }, { list: "threat_watch", ok: true, unexplained: 0 }]);
    expect(db.rows("asset_list_checks")).toHaveLength(2);
    expect(db.rows("asset_list_checks")[0]).toMatchObject({ owner: "o1", day: "2027-01-10", compared: 1 });
  });

  it("keeps what differed", async () => {
    const db = seed();
    db.tables.threat_assets.push({ id: "t2", owner: "o1", kind: "kit_item", asset_key: "kit:9", register_asset_id: null });
    await checkOwner(db.client, "o1", owner, NOW);
    expect(db.rows("asset_list_checks").find((r) => r.list === "threat_watch")).toMatchObject({ unexplained: 1, detail: { unexplained: [{ ref: "kit_item|kit:9", reason: "not_in_register" }] } });
  });

  it("a failed read is a failed check, never a clean one", async () => {
    const db = seed();
    db.fail({ table: "asset_inventory", op: "select", message: "down" });
    expect(await checkOwner(db.client, "o1", owner, NOW)).toMatchObject([{ list: "estate_map", ok: false }, { list: "threat_watch", ok: true }]);
    expect(db.rows("asset_list_checks").find((r) => r.list === "estate_map")).toMatchObject({ ok: false });
  });

  it("leaves Threat Watch out while it is switched off", async () => {
    expect((await checkOwner(seed().client, "o1", "off", NOW)).map((c) => c.list)).toEqual(["estate_map"]);
  });
});

describe("the clean-day count", () => {
  const day = (id: string, d: string, list: string, unexplained: number, ok = true) => ({ id, owner: "o1", day: d, list, ok, unexplained });

  it("counts one list's clean days since its last difference, and throws when it can't read them", async () => {
    const db = seed();
    db.tables.asset_list_checks.push(day("1", "2027-01-05", "estate_map", 2), day("2", "2027-01-06", "estate_map", 0), day("3", "2027-01-07", "estate_map", 0), day("4", "2027-01-08", "estate_map", 0, false), day("5", "2027-01-08", "threat_watch", 3));
    expect(await loadCleanDays(db.client, "estate_map")).toBe(2);
    expect(await loadCleanDays(db.client, "threat_watch")).toBe(0);
    db.fail({ table: "asset_list_checks", op: "select", message: "down" });
    await expect(loadCleanDays(db.client, "estate_map")).rejects.toThrow("asset_list_checks: down");
  });

  it("forgets checks older than 120 days, and says when it couldn't", async () => {
    const db = seed();
    db.tables.asset_list_checks.push(day("1", "2026-09-11", "estate_map", 0), day("2", "2026-09-12", "estate_map", 0));
    expect(await forgetOldChecks(db.client, NOW)).toBeNull();
    expect(db.rows("asset_list_checks").map((r) => r.id)).toEqual(["2"]);
    db.fail({ table: "asset_list_checks", op: "delete", message: "down" });
    expect(await forgetOldChecks(db.client, NOW)).toBe("down");
  });
});
