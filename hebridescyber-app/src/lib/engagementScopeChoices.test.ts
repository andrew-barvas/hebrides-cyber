import { describe, expect, it } from "vitest";
import { loadScopeChoices } from "./engagementScopeChoices";
import { memoryDb } from "./threatWatch/testDb";

const NOW = new Date("2027-01-10T12:00:00Z");
const host = (asset_key: string, over: object = {}) => ({ id: `r-${asset_key}`, owner: "o1", kind: "web_host", asset_key, display_name: null, status: "active", ...over });
const proof = (domain: string, over: object = {}) => ({ owner: "o1", domain, verified_at: "2026-12-01T00:00:00Z", expires_at: "2027-03-01T00:00:00Z", ...over });

describe("loadScopeChoices", () => {
  it("offers only sites whose ownership proof is current", async () => {
    const db = memoryDb({
      assets: [host("ok.test", { display_name: "Shop" }), host("lapsed.test"), host("never.test"), host("retired.test", { status: "retired" }), host("theirs.test", { owner: "o2" }), host("device:1", { kind: "device" })],
      verifications: [proof("ok.test"), proof("lapsed.test", { expires_at: "2027-01-01T00:00:00Z" }), proof("never.test", { verified_at: null }), proof("retired.test"), proof("theirs.test", { owner: "o2" }), proof("unregistered.test")],
    });
    expect(await loadScopeChoices(db.client, "o1", NOW)).toEqual({ status: "ok", data: [{ host: "ok.test", name: "Shop" }] });
  });

  it("a proof on the parent domain doesn't confirm a subdomain, as the scope gate has it", async () => {
    const db = memoryDb({ assets: [host("www.a.test")], verifications: [proof("a.test")] });
    expect(await loadScopeChoices(db.client, "o1", NOW)).toEqual({ status: "ok", data: [] });
  });

  it.each(["assets", "verifications"])("is a failure when %s can't be read, never an empty list", async (table) => {
    const db = memoryDb({ assets: [host("ok.test")], verifications: [proof("ok.test")] });
    db.fail({ table, op: "select", message: "down" });
    expect((await loadScopeChoices(db.client, "o1", NOW)).status).toBe("error");
  });
});
