import { describe, expect, it } from "vitest";
import { loadScanEvidence, scansWithEvidence } from "./scanEvidence";
import { loadLatestHostScans } from "./emergingThreatAlerts";
import { memoryDb } from "./threatWatch/testDb";

const NOW = new Date("2026-12-16T12:00:00Z");
const fp = (version: string) => ({ fingerprint: { status: "checked", technologies: [{ name: "nginx", version, category: "", confidence: "high", source: "header" }], riskySoftware: [] } });
const scan = (id: string, status: string, hour: number) => ({ id, owner: "o1", target_url: "https://a.test", status, created_at: new Date(Date.UTC(2026, 11, 16, hour)).toISOString() });

describe("loadScanEvidence", () => {
  it("reads full scans and rechecks by scan id", async () => {
    const db = memoryDb({ scan_results: [{ id: "r1", scan_id: "s1", results: { a: 1 } }], version_reads: [{ scan_id: "s2", owner: "o1", evidence: { b: 2 } }] });
    expect([...(await loadScanEvidence(db.client, ["s1", "s2", "s3"]))]).toEqual([["s1", { a: 1 }], ["s2", { b: 2 }]]);
  });

  it("still reads full scans before the migration, and throws on any other failure", async () => {
    const db = memoryDb({ scan_results: [{ id: "r1", scan_id: "s1", results: { a: 1 } }] });
    db.fail({ table: "version_reads", op: "select", message: "missing", code: "42P01", once: true });
    expect((await loadScanEvidence(db.client, ["s1"])).size).toBe(1);
    db.fail({ table: "version_reads", op: "select", message: "timeout", once: true });
    await expect(loadScanEvidence(db.client, ["s1"])).rejects.toThrow("timeout");
  });
});

describe("evidence that can't be used", () => {
  it("asks for nothing without scan ids, and leaves out a scan stored with no result", async () => {
    const db = memoryDb({ scan_results: [{ id: "r1", scan_id: "s1", results: null }], version_reads: [{ scan_id: "s2", owner: "o1", evidence: null }] });
    expect((await loadScanEvidence(db.client, ["s1", "s2"])).size).toBe(0);
    db.fail({ table: "scan_results", op: "select", message: "timeout" });
    expect((await loadScanEvidence(db.client, [])).size).toBe(0);
    await expect(loadScanEvidence(db.client, ["s1"])).rejects.toThrow("timeout");
  });
});

describe("a recheck newer than the site's scan", () => {
  it("is what the emerging-threat run matches", async () => {
    const db = memoryDb({ scans: [scan("s1", "completed", 1), scan("s2", "rechecked", 2)], scan_results: [{ id: "r1", scan_id: "s1", results: fp("1.20.0") }], version_reads: [{ scan_id: "s2", owner: "o1", evidence: fp("1.28.0") }] });
    const [host] = await loadLatestHostScans(db.client, "o1", NOW);
    expect(host).toMatchObject({ scanId: "s2", inventory: [{ tech: "nginx", version: "1.28.0" }] });
  });
});

describe("a finding's recheck, which reads no versions", () => {
  const seed = () => memoryDb({ scans: [scan("s1", "completed", 1), scan("s2", "rechecked", 2)], scan_results: [{ id: "r1", scan_id: "s1", results: fp("1.20.0") }], version_reads: [] });

  it("doesn't hide what the site's last scan saw", async () => {
    const [host] = await loadLatestHostScans(seed().client, "o1", NOW);
    expect(host).toMatchObject({ scanId: "s1", inventory: [{ tech: "nginx", version: "1.20.0" }] });
  });

  it("is told apart by what was stored, and an unreadable answer is an error", async () => {
    const db = seed();
    db.fail({ table: "version_reads", op: "select", message: "timeout", once: true });
    await expect(scansWithEvidence(db.client, [scan("s2", "rechecked", 2)])).rejects.toThrow("timeout");
    expect(await scansWithEvidence(db.client, [scan("s2", "rechecked", 2)])).toEqual([]);
  });
});
