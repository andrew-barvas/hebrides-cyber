import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const m = vi.hoisted(() => ({ view: vi.fn(), gate: vi.fn() }));
vi.mock("./findingsView", async (o) => ({ ...(await o<typeof import("./findingsView")>()), loadFindingsView: m.view }));
vi.mock("./planAccess", async (o) => ({ ...(await o<typeof import("./planAccess")>()), planGate: m.gate }));

import type { SupabaseClient } from "@supabase/supabase-js";
import { createFakeDb, type FakeDb } from "./assetRegister/testFakeDb";
import type { FindingRow } from "./findingsView";
import { loadPulse, type Pulse } from "./pulse";
import { loadPulseScope, pulseTags, UNTAGGED } from "./pulseTags";

const now = new Date("2026-12-24T09:00:00Z");
const ME = "me";
const sb = (db: FakeDb) => db.client as unknown as SupabaseClient;
const finding = (host: string, severity: string) => ({ key: host, host, checkId: "c", severity, triage: null, knownExploited: false, slaState: null, status: null }) as unknown as FindingRow;

const asset = (id: string, kind: string, key: string, owner = ME) => ({ id, owner, kind, asset_key: key, status: "active", last_seen_at: now.toISOString() });

function seed(): FakeDb {
  return createFakeDb({
    monitored_targets: ["https://Shop.example", "https://blog.example", "https://new.example"].map((target_url, i) => ({ id: `t${i}`, owner: ME, target_url })),
    scans: [],
    asset_inventory: [],
    finding_lifecycle: [],
    engagements: [{ id: "g1", owner: ME, state: "in_window" }],
    uptime_monitors: ["https://shop.example", "https://blog.example"].map((target_url, i) => ({ id: `u${i}`, owner: ME, target_url, last_status: "down", last_checked_at: now.toISOString() })),
    account_tags: [{ id: "red", owner: ME, name: "Client A" }, { id: "blue", owner: ME, name: "Client B" }, { id: "x", owner: "other", name: "Theirs" }],
    assets: [asset("a1", "web_host", "shop.example"), asset("a2", "web_host", "blog.example"), asset("a3", "kit_item", "kit:1"), asset("a9", "web_host", "new.example", "other")],
    asset_tags: [
      { asset_id: "a1", tag_id: "red", owner: ME },
      { asset_id: "a1", tag_id: "blue", owner: ME },
      { asset_id: "a3", tag_id: "red", owner: ME },
      { asset_id: "a9", tag_id: "red", owner: "other" },
    ],
    // Threat Watch keeps its own asset rows, with ids of their own.
    threat_assets: [
      { id: "w1", owner: ME, kind: "web_host", asset_key: "shop.example" },
      { id: "w2", owner: ME, kind: "service", asset_key: "shop.example:22/tcp" },
      { id: "w3", owner: ME, kind: "web_host", asset_key: "blog.example" },
    ],
    threat_exposures: ["w1", "w2", "w3"].map((asset_id, i) => ({ id: `e${i}`, owner: ME, asset_id, verdict: "exposed", status: "open" })),
  });
}

const counts = (p: Pulse) => ({ sites: p.sites?.monitored, findings: p.findings?.open, uptime: p.uptime?.down, exposed: p.threats?.exposed, assets: p.assets?.known });

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  vi.stubEnv("ASSET_REGISTER_ENABLED", "true");
  m.gate.mockReset().mockResolvedValue("ok");
  m.view.mockReset().mockResolvedValue({ ok: true, data: { available: true, detailComplete: true, truncated: false, slaEnabled: false, rows: [finding("shop.example", "high"), finding("blog.example", "low"), finding("new.example", "low")], detailByHost: new Map() } });
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
});

describe("the Overview for one tag", () => {
  it("counts only what carries it, services with their website, and leaves out what can't be split", async () => {
    const db = seed();
    const pulse = await loadPulse(sb(db), ME, now, { scope: await loadPulseScope(sb(db), ME, "red") });
    expect(counts(pulse)).toEqual({ sites: 1, findings: 1, uptime: 1, exposed: 2, assets: 2 });
    expect(pulse).toMatchObject({ filtered: true, tests: null, couldNotCheck: [] });
  });

  it("adds up: one tag and no tag make the whole", async () => {
    const db = seed();
    const all = counts(await loadPulse(sb(db), ME, now));
    const tagged = counts(await loadPulse(sb(db), ME, now, { scope: await loadPulseScope(sb(db), ME, "red") }));
    const rest = counts(await loadPulse(sb(db), ME, now, { scope: await loadPulseScope(sb(db), ME, UNTAGGED) }));
    expect(all).toEqual({ sites: 3, findings: 3, uptime: 2, exposed: 3, assets: 3 });
    for (const key of Object.keys(all) as Array<keyof typeof all>) expect([key, tagged[key]! + rest[key]!]).toEqual([key, all[key]]);
  });

  it("fails rather than count part when the tags can't be read", async () => {
    const q: Record<string, unknown> = { limit: async () => ({ data: null, error: { message: "down" } }) };
    for (const step of ["select", "eq", "order"]) q[step] = () => q;
    const broken = { from: () => q };
    await expect(loadPulseScope(broken as unknown as SupabaseClient, ME, "red")).rejects.toThrow("down");
  });

  it("offers the account's own tags, and none without the asset register", async () => {
    expect((await pulseTags(sb(seed()), ME)).map((t) => t.name)).toEqual(["Client A", "Client B"]);
    m.gate.mockResolvedValue("denied");
    expect(await pulseTags(sb(seed()), ME)).toEqual([]);
    m.gate.mockResolvedValue("error");
    await expect(pulseTags(sb(seed()), ME)).rejects.toThrow();
  });
});
