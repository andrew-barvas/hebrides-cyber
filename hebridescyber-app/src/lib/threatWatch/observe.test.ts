import { describe, expect, it } from "vitest";
import { mergeObservations, readOwnerSources, sourceAllowed, type OwnerSources, type StoredAsset } from "./observe";
import { memoryDb } from "./testDb";

const NOW = new Date("2026-12-14T12:00:00.000Z");
const PRO = { ownerId: "o1", plan: "pro", status: "active", isAdmin: false, slackWebhookUrl: null, teamsWebhookUrl: null };

const stored = (kind: StoredAsset["kind"], key: string): StoredAsset => ({ id: `id-${key}`, kind, asset_key: key, label: key, facts: {}, facts_hash: "h", last_seen_at: "2026-12-01T00:00:00.000Z" });
const scanRow = (host: string, nmap: unknown) => ({
  host,
  scanId: "s1",
  scannedAt: "2026-12-13T00:00:00.000Z",
  results: { fingerprint: { status: "checked" as const, technologies: [], riskySoftware: [] }, extended: { nmap } } as never,
});

describe("sourceAllowed", () => {
  it("follows the source's tier, active subscriptions only, admins exempt", () => {
    expect(sourceAllowed(PRO, "pro")).toBe(true);
    expect(sourceAllowed({ ...PRO, plan: "agency" }, "pro")).toBe(true);
    expect(sourceAllowed({ ...PRO, plan: "basic" }, "pro")).toBe(false);
    expect(sourceAllowed({ ...PRO, plan: "basic" }, "basic")).toBe(true);
    expect(sourceAllowed({ ...PRO, status: "past_due" }, "pro")).toBe(false);
    expect(sourceAllowed({ isAdmin: true, plan: null, status: null }, "agency")).toBe(true);
  });
});

describe("mergeObservations", () => {
  const ok = <T>(value: T) => ({ ok: true as const, value });
  const failed = (note: string) => ({ ok: false as const, note });

  it("marks stored assets Couldn't check when their source failed", () => {
    const sources: OwnerSources = { web: failed("web down"), kit: failed("kit down"), devices: failed("devices down") };
    const { assets, removed } = mergeObservations(sources, [stored("web_host", "h"), stored("service", "h:22/tcp"), stored("kit_item", "kit:1"), stored("device", "device:1")], NOW);
    expect(removed).toEqual([]);
    expect(assets.map((a) => [a.key, a.health])).toEqual([
      ["h", { state: "error", note: "web down" }],
      ["h:22/tcp", { state: "error", note: "web down" }],
      ["kit:1", { state: "error", note: "kit down" }],
      ["device:1", { state: "error", note: "devices down" }],
    ]);
  });

  it("handles services by what the latest service scan did", () => {
    const sources: OwnerSources = {
      web: ok([scanRow("a", { status: "completed", ports: [] }), scanRow("b", { status: "error" }), scanRow("c", { status: "skipped" }), scanRow("e", { status: "completed", ports: [{ port: 443, protocol: "tcp", state: "open", service: "https" }] })]),
      kit: null,
      devices: null,
    };
    const { assets } = mergeObservations(sources, [stored("service", "a:22/tcp"), stored("service", "b:22/tcp"), stored("service", "c:22/tcp"), stored("service", "d:22/tcp"), stored("service", "e:22/tcp"), stored("web_host", "d")], NOW);
    const byKey = new Map(assets.map((x) => [x.key, x]));
    expect(byKey.get("e:22/tcp")).toMatchObject({ health: { state: "ok" }, facts: {} }); // closed now
    expect(byKey.get("e:22/tcp")!.inconclusive).toBeUndefined();
    // Nothing open at all is as likely a filtered or sleeping host.
    expect(byKey.get("a:22/tcp")!.inconclusive).toBe("the last service scan of a found no open ports at all");
    expect(byKey.get("b:22/tcp")!.health).toEqual({ state: "error", note: "the last service scan of b failed" });
    expect(byKey.has("c:22/tcp")).toBe(false); // no service detection this time: left alone
    expect(byKey.get("d:22/tcp")!.health.state).toBe("stale");
    expect(byKey.get("d")!.health.state).toBe("stale");
  });

  it("removes deleted kit and devices, and leaves sources the plan lacks alone", () => {
    const merged = mergeObservations({ web: ok([]), kit: ok([]), devices: ok([]) }, [stored("kit_item", "kit:1"), stored("device", "device:1")], NOW);
    expect(merged.removed.map((r) => r.asset_key)).toEqual(["kit:1", "device:1"]);
    const basic = mergeObservations({ web: ok([]), kit: null, devices: null }, [stored("kit_item", "kit:1"), stored("device", "device:1")], NOW);
    expect(basic).toEqual({ assets: [], removed: [] });
  });

  it("keeps a live device that has never reported, and doesn't duplicate what it saw", () => {
    const device = { id: "1", name: "PC", hostname: null, last_seen_at: null, revoked_at: null };
    const merged = mergeObservations({ web: ok([scanRow("a", { status: "completed", ports: [] }), scanRow("a", { status: "completed", ports: [] })]), kit: null, devices: ok([{ device, inventory: null }]) }, [stored("device", "device:1")], NOW);
    expect(merged.removed).toEqual([]);
    expect(merged.assets.map((a) => a.key)).toEqual(["a"]);
  });
});

describe("readOwnerSources", () => {
  const seed = () =>
    memoryDb({
      scans: [
        { id: "s1", owner: "o1", target_url: "https://a.example.test", status: "completed", created_at: "2026-12-13T00:00:00.000Z" },
        { id: "s0", owner: "o1", target_url: "https://a.example.test", status: "completed", created_at: "2026-12-12T00:00:00.000Z" },
        { id: "sx", owner: "o1", target_url: "https://b.example.test", status: "completed", created_at: "2026-12-13T00:00:00.000Z" },
      ],
      scan_results: [{ scan_id: "s1", results: { fingerprint: { status: "checked", technologies: [], riskySoftware: [] } } }],
      kit_items: [{ id: "k1", owner: "o1", catalogue_id: null, other_name: "NAS", label: null, model: null, version: null, updated_at: null }],
      agent_devices: [
        { id: "d1", owner: "o1", name: "PC", hostname: null, last_seen_at: "2026-12-14T00:00:00.000Z", revoked_at: null },
        { id: "d2", owner: "o1", name: "New", hostname: null, last_seen_at: null, revoked_at: null },
      ],
      agent_inventories: [
        { device_id: "d1", received_at: "2026-12-13T00:00:00.000Z", inventory: { old: true } },
        { device_id: "d1", received_at: "2026-12-14T00:00:00.000Z", inventory: { new: true } },
      ],
    });

  it("reads the latest scan per host, kit and each device's latest report", async () => {
    const s = await readOwnerSources(seed().client, PRO, NOW);
    expect(s.web.ok && s.web.value.map((r) => [r.host, r.scanId])).toEqual([["a.example.test", "s1"]]); // b has no stored result
    expect(s.kit?.ok && s.kit.value).toHaveLength(1);
    expect(s.devices?.ok && s.devices.value).toEqual([{ device: expect.objectContaining({ id: "d1" }), inventory: { inventory: { new: true }, received_at: "2026-12-14T00:00:00.000Z" } }]);
  });

  it("reads only the web source on Basic", async () => {
    const s = await readOwnerSources(seed().client, { ...PRO, plan: "basic" }, NOW);
    expect(s.kit).toBeNull();
    expect(s.devices).toBeNull();
  });

  it("reports each failed source on its own", async () => {
    for (const [table, key, note] of [
      ["scans", "web", "we couldn't read this account's scans"],
      ["scan_results", "web", "we couldn't read this account's scan results"],
      ["kit_items", "kit", "we couldn't read your Kit Watch list"],
      ["agent_devices", "devices", "we couldn't read this account's devices"],
      ["agent_inventories", "devices", "we couldn't read the device agents' reports"],
    ] as const) {
      const db = seed();
      db.fail({ table, op: "select", message: "boom" });
      const s = await readOwnerSources(db.client, PRO, NOW);
      expect(s[key]).toEqual({ ok: false, note });
    }
  });

  it("treats missing kit or agent tables as empty", async () => {
    const db = seed();
    db.fail({ table: "kit_items", op: "select", message: "missing", code: "42P01" });
    db.fail({ table: "agent_devices", op: "select", message: "missing", code: "42P01" });
    const s = await readOwnerSources(db.client, PRO, NOW);
    expect(s.kit).toEqual({ ok: true, value: [] });
    expect(s.devices).toEqual({ ok: true, value: [] });
    const none = memoryDb();
    expect((await readOwnerSources(none.client, PRO, NOW)).web).toEqual({ ok: true, value: [] });
  });
});
