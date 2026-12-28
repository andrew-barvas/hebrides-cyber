import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { loadOwned } from "./ownedList";
import { clearAdvisoryCache } from "./publicAdvisories";
import { memoryDb, type MemoryDb } from "./testDb";

const day = (days: number) => new Date(Date.now() - days * 86_400_000).toISOString();
const kev = (cve_id: string, product: string) => ({ id: cve_id, cve_id, vendor: "Mozilla", product, name: `${product} flaw`, description: null, date_added: day(2).slice(0, 10), ransomware: false, vendor_links: [], cwes: [], epss: null });
const laptop = (id: string, owner: string, seen: string, name: string) => ({ id, owner, kind: "device", asset_key: `device:${id}`, label: `${owner}-${id}`, last_seen_at: seen, facts: { device: { osFamily: "windows", osName: "Microsoft Windows 11 Pro", osVersion: "10.0.22631.1", software: [{ name, version: "1.0" }] } } });
let db: MemoryDb;
beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  clearAdvisoryCache();
  db = memoryDb({
    exploited_vulnerabilities: [kev("CVE-2026-1001", "Mozilla Firefox"), kev("CVE-2026-1002", "Mozilla Firefox"), kev("CVE-2026-1003", "Mozilla Firefox")],
    threat_advisory_facts: [],
    threat_watch_runs: [],
    tool_kill_switches: [],
    threats: [{ id: "t1", status: "published" }, { id: "t2", status: "draft" }],
    threat_cves: [{ id: "c1", threat_id: "t1", cve_id: "CVE-2026-1002" }, { id: "c2", threat_id: "t2", cve_id: "CVE-2026-1003" }],
    threat_assets: [laptop("a1", "o", day(1), "Mozilla Firefox"), laptop("a2", "o", day(45), "Mozilla Firefox"), laptop("a3", "other", day(1), "Mozilla Firefox")],
  });
});
afterEach(() => {
  vi.unstubAllEnvs();
});

describe("loadOwned", () => {
  it("compares this account's own recent assets, leaving out flaws a published threat covers", async () => {
    const r = await loadOwned(db.client, "o");
    expect(r).toMatchObject({ ok: true, value: { total: 2, allAssets: true, lastCheckFailed: false } });
    const matches = r.ok && r.value ? r.value.matches : [];
    expect(matches.map((m) => [m.cveId, m.assets.map((a) => a.label)])).toEqual([["CVE-2026-1003", ["o-a1"]], ["CVE-2026-1001", ["o-a1"]]]);
  });

  it("says nothing while the list is switched off", async () => {
    db.tables.tool_kill_switches = [{ id: "k", tool_name: "threat_watch.auto_list", disabled: true }];
    expect(await loadOwned(db.client, "o")).toEqual({ ok: true, value: null });
  });

  it.each(["exploited_vulnerabilities", "threat_assets", "threats", "threat_cves", "tool_kill_switches"])("is an error, never an empty list, when %s can't be read", async (table) => {
    db.fail({ table, op: "select", message: "down" });
    expect(await loadOwned(db.client, "o")).toMatchObject({ ok: false });
  });
});
