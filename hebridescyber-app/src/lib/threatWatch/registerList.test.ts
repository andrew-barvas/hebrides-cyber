import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { BENCH_CASES } from "../../../bench/threatWatch/fixtures";
vi.mock("./threatTickets", async (importOriginal) => ({ ...(await importOriginal<typeof import("./threatTickets")>()), closeVerifiedThreatTickets: vi.fn(async () => ({ closed: 0, failed: 0 })) }));
import { compactFacts, unobservedAsset } from "./assets";
import { evaluateThreat } from "./engine";
import { linkToRegister, storedFromRegister } from "./registerList";
import { evaluateOwner, type PublishedThreat } from "./runner";
import type { StoredAsset } from "./observe";
import { IIS_PRESENCE_RULES } from "./starters";
import type { ThreatSnapshot } from "./catalogue";
import { memoryDb, type MemoryDb } from "./testDb";

const T0 = new Date("2026-12-14T06:00:00.000Z");
const at = (days: number) => new Date(T0.getTime() + days * 86_400_000);
const owner = { ownerId: "o1", isAdmin: false, status: "active", plan: "pro", slackWebhookUrl: null, teamsWebhookUrl: null };
const threats: PublishedThreat[] = [
  { id: "t-iis", slug: "iis", version: 1, kevDateAdded: null, snapshot: { version: 1, severity: "high", rules: IIS_PRESENCE_RULES, cves: [] } as unknown as ThreatSnapshot },
];

const seed = (): MemoryDb => {
  const db = memoryDb({
    scans: [{ id: "s1", owner: "o1", target_url: "https://www.example.test", status: "completed", created_at: at(-1).toISOString(), completed_at: at(-1).toISOString() }],
    scan_results: [{
      scan_id: "s1",
      results: {
        fingerprint: { status: "checked", technologies: [{ name: "IIS", version: null, category: "web-server", confidence: "high", source: "header" }], riskySoftware: [] },
        extended: { nmap: { status: "completed", ports: [{ port: 443, protocol: "tcp", state: "open", service: "https", product: "Microsoft IIS httpd", productVersion: "10.0" }] } },
      },
    }],
    agent_devices: [], agent_inventories: [], threat_assets: [], threat_exposures: [], threats: [], threat_versions: [], threat_cves: [],
    kit_items: [{ id: "k1", owner: "o1", catalogue_id: null, other_name: "Router", label: null, model: null, version: "1.0", updated_at: at(-2).toISOString() }],
    assets: [{ id: "r-web", owner: "o1", kind: "web_host", asset_key: "www.example.test", label: "www.example.test", display_name: "Shop" }],
  });
  db.setNow(T0.toISOString());
  return db;
};
/** What a customer is told, by asset rather than by row id. */
const verdicts = (db: MemoryDb) => {
  const key = new Map(db.rows("threat_assets").map((a) => [a.id, `${a.kind}|${a.asset_key}`]));
  return db.rows("threat_exposures").map((e) => ({ asset: key.get(e.asset_id), threat: e.threat_id, verdict: e.verdict, confidence: e.confidence, reason: e.reason, evidence: e.evidence, hash: e.evidence_hash, status: e.status, check: e.check_error })).sort((a, b) => `${a.asset}`.localeCompare(`${b.asset}`));
};

describe("Threat Watch on the register", () => {
  beforeEach(() => vi.unstubAllEnvs());
  afterEach(() => vi.unstubAllEnvs());
  const run = async (db: MemoryDb, flag: string, days = 0) => {
    vi.stubEnv("ONE_ASSET_LIST", flag);
    return evaluateOwner(db.client, owner, threats, at(days));
  };

  it("gives the same verdicts and evidence from both lists: scanned, gone stale, and with scans unreadable", async () => {
    const before = seed();
    const after = seed();
    for (const days of [0, 45]) {
      await run(before, "", days);
      await run(after, "threat_watch", days);
      expect(verdicts(before).length).toBeGreaterThan(0);
      expect(verdicts(after)).toEqual(verdicts(before));
    }
    for (const db of [before, after]) db.fail({ table: "scans", op: "select", message: "down" });
    await run(before, "", 46);
    await run(after, "threat_watch", 46);
    expect(verdicts(after)).toEqual(verdicts(before));
  });

  it("shows the name the customer gave the asset, and goes back when the flag does", async () => {
    const db = seed();
    const label = (key: string) => db.rows("threat_assets").find((a) => a.asset_key === key)?.label;
    await run(db, "threat_watch");
    expect(label("www.example.test")).toBe("Shop (www.example.test)");
    expect(label("www.example.test:443/tcp")).toBe("www.example.test port 443 (https)");
    await run(db, "");
    expect(label("www.example.test")).toBe("www.example.test");
  });

  it("links every asset to the register, a service to its website, adding what the register lacks", async () => {
    const db = seed();
    await run(db, "threat_watch");
    const kit = db.rows("assets").find((a) => a.asset_key === "kit:k1");
    expect(kit).toMatchObject({ kind: "kit_item", label: "Router" });
    expect(Object.fromEntries(db.rows("threat_assets").map((a) => [a.asset_key, a.register_asset_id]))).toEqual({ "www.example.test": "r-web", "www.example.test:443/tcp": "r-web", "kit:k1": kit!.id });
  });

  it("with the flag off, links what exists and adds nothing", async () => {
    const db = seed();
    await run(db, "");
    expect(db.rows("assets")).toHaveLength(1);
    expect(db.rows("threat_assets").find((a) => a.kind === "kit_item")?.register_asset_id ?? null).toBeNull();
    expect(db.rows("threat_assets").find((a) => a.kind === "web_host")?.register_asset_id).toBe("r-web");
  });

  it("an unreadable register stops the run with the flag on, and changes nothing with it off", async () => {
    const db = seed();
    db.fail({ table: "assets", op: "select", message: "register down" });
    await expect(run(db, "threat_watch")).rejects.toThrow(/register/i);
    expect(db.rows("threat_exposures")).toEqual([]);

    // Priorities read the register too, and have always needed it: only this module's use is under test here.
    const off = seed();
    off.tables.threat_assets.push({ id: "t1", owner: "o1", kind: "web_host", asset_key: "www.example.test", label: "www.example.test", register_asset_id: null });
    off.fail({ table: "assets", op: "select", message: "register down" });
    expect(await linkToRegister(off.client, "o1", { create: false })).toEqual({ ok: false, error: expect.stringContaining("register down") });
  });

  it("a dry run writes nothing to either list", async () => {
    const db = seed();
    vi.stubEnv("ONE_ASSET_LIST", "threat_watch");
    await evaluateOwner(db.client, owner, threats, T0, { dryRun: true });
    expect(db.writes).toEqual({});
  });
});

describe("the benchmark on both lists", () => {
  it("matches the same threats for every case", async () => {
    const rows = BENCH_CASES.map((c, i) => ({ id: `ta${i}`, owner: "o1", kind: c.asset.kind, asset_key: c.asset.kind === "service" ? `h${i}.test:22/tcp` : c.asset.kind === "web_host" ? `h${i}.test` : `${c.asset.kind}:${i}`, label: c.asset.label, facts: compactFacts(c.asset.facts), facts_hash: "x", last_seen_at: T0.toISOString(), register_asset_id: null }));
    const db = memoryDb({ threat_assets: structuredClone(rows), assets: [] });
    const fromRegister = await storedFromRegister(db.client, "o1", structuredClone(rows) as unknown as StoredAsset[], { create: true });
    expect(fromRegister.stored).toHaveLength(BENCH_CASES.length);
    BENCH_CASES.forEach((c, i) => {
      const read = (s: StoredAsset) => evaluateThreat({ version: 1, rules: [c.rule] }, [{ ...unobservedAsset(s, "n"), health: c.asset.health, inconclusive: c.asset.inconclusive }])[0];
      expect(read(fromRegister.stored[i]), c.id).toEqual(read(rows[i] as unknown as StoredAsset));
    });
  });
});
