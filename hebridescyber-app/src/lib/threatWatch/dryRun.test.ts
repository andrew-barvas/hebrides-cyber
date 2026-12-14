import { describe, expect, it } from "vitest";
import { rule } from "../../../bench/threatWatch/fixtures";
import { countDryRun, dryRunCounts } from "./dryRun";
import { IIS_PRESENCE_RULES } from "./starters";
import { memoryDb } from "./testDb";

const web = (owner: string, techs: string[]) => ({ owner, kind: "web_host", asset_key: `${owner}.example.test`, label: owner, facts: { web: techs.map((tech) => ({ tech, version: null, packagedBy: null })) }, last_seen_at: null });
const device = (owner: string, truncated = false) => ({
  owner,
  kind: "device",
  asset_key: `device:${owner}`,
  label: owner,
  facts: { device: { osFamily: "windows", osName: "", osVersion: "", osBuild: "", softwareChecked: true, software: [{ name: "Microsoft Exchange Server", version: "15.2" }], hotfixes: ["KB1000001"], ...(truncated ? { softwareTruncated: true } : {}) } },
  last_seen_at: null,
});
const KB = rule({ id: "kb", source: "agent_software", product: "Exchange", vulnerable_if: { kb_missing_any: ["KB5042222"] } });

describe("countDryRun", () => {
  it("counts what the engine would say across accounts", () => {
    const c = countDryRun(IIS_PRESENCE_RULES, [web("a", ["IIS"]), web("b", ["IIS", "ASP.NET"]), web("c", ["nginx"]), device("a")] as never);
    expect(c).toEqual({ exposed: 0, possiblyExposed: 2, accounts: 2, assetsEvaluated: 3, truncatedDevices: 0, engine: "exposure_engine" });
    expect(countDryRun([KB], [device("a"), device("b", true), { ...device("c"), facts: null }] as never)).toMatchObject({ exposed: 2, accounts: 2, truncatedDevices: 1 });
  });
});

describe("dryRunCounts", () => {
  it("reads only the asset kinds the rules use, page by page", async () => {
    const rows = [...Array.from({ length: 1500 }, (_, i) => ({ id: `w${String(i).padStart(5, "0")}`, ...web(`o${i}`, ["IIS"]) })), { id: "z", ...device("o1") }];
    const db = memoryDb({ threat_assets: rows });
    const r = await dryRunCounts(db.client, { rules: IIS_PRESENCE_RULES });
    expect(r).toEqual({ ok: true, counts: { exposed: 0, possiblyExposed: 1500, accounts: 1500, assetsEvaluated: 1500, truncatedDevices: 0, engine: "exposure_engine" } });
  });

  it("is zero with no rules or before the migration, and reports a failed read", async () => {
    expect(await dryRunCounts(memoryDb().client, { rules: [] })).toMatchObject({ ok: true, counts: { exposed: 0, possiblyExposed: 0, accounts: 0 } });
    const missing = memoryDb();
    missing.fail({ table: "threat_assets", op: "select", message: "missing", code: "42P01" });
    expect(await dryRunCounts(missing.client, { rules: [KB] })).toMatchObject({ ok: true, counts: { assetsEvaluated: 0 } });
    const broken = memoryDb();
    broken.fail({ table: "threat_assets", op: "select", message: "boom" });
    expect(await dryRunCounts(broken.client, { rules: [KB] })).toEqual({ ok: false, status: 500, error: "boom" });
  });
});
