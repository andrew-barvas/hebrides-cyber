import { describe, expect, it } from "vitest";
import { readsRegister } from "./readSwitch";

describe("readsRegister", () => {
  it("is off unless the reader is named", () => {
    for (const value of [undefined, "", "true", "estate_map"]) expect(readsRegister("threat_watch", { ONE_ASSET_LIST: value })).toBe(false);
  });
  it("switches each reader on its own", () => {
    expect(readsRegister("threat_watch", { ONE_ASSET_LIST: "threat_watch" })).toBe(true);
    expect(readsRegister("estate_map", { ONE_ASSET_LIST: "threat_watch" })).toBe(false);
    expect(readsRegister("estate_map", { ONE_ASSET_LIST: " threat_watch , estate_map " })).toBe(true);
  });
});
