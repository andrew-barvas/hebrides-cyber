import { describe, expect, it, vi } from "vitest";
import { findPreviousFindings } from "../scanReport";
import { recentRecheckRuns } from "./recheckRuns";
import { memoryDb } from "./testDb";

const at = (h: number) => new Date(Date.UTC(2026, 11, 14, h)).toISOString();
const recheck = { id: "r1", owner: "o1", scan_job_id: "j1", scan_id: "s2", requested_at: at(2) };

describe("recentRecheckRuns", () => {
  it("names the account's recheck jobs and scans", async () => {
    const db = memoryDb({ threat_rechecks: [recheck, { ...recheck, id: "r2", scan_job_id: "j2", scan_id: null }, { ...recheck, id: "r3", owner: "o2", scan_job_id: "j3", scan_id: "s9" }] });
    const runs = await recentRecheckRuns(db.client, "o1");
    expect([...runs.jobIds].sort()).toEqual(["j1", "j2"]);
    expect([...runs.scanIds]).toEqual(["s2"]);
    expect((await recentRecheckRuns(db.client)).jobIds.size).toBe(3);
  });

  it("counts every scan as ordinary when it can't be read", async () => {
    const db = memoryDb({ threat_rechecks: [recheck] });
    db.fail({ table: "threat_rechecks", op: "select", message: "none", code: "42P01" });
    expect((await recentRecheckRuns(db.client, "o1")).jobIds.size).toBe(0);
    const throws = { from: vi.fn(() => { throw new Error("offline"); }) };
    expect((await recentRecheckRuns(throws as never, "o1")).scanIds.size).toBe(0);
  });
});

describe("recentRecheckRuns with KEV rechecks (E-79)", () => {
  const kev = { id: "k1", owner: "o1", scan_job_id: "kj1", scan_id: "ks1", requested_at: at(2) };

  it("names both kinds of recheck, skipping a KEV recheck whose job was removed", async () => {
    const db = memoryDb({ threat_rechecks: [recheck], exposure_rechecks: [kev, { ...kev, id: "k2", scan_job_id: null, scan_id: "ks2" }, { ...kev, id: "k3", owner: "o2", scan_job_id: "kj3", scan_id: "ks3" }] });
    const runs = await recentRecheckRuns(db.client, "o1");
    expect([...runs.jobIds].sort()).toEqual(["j1", "kj1"]);
    expect([...runs.scanIds].sort()).toEqual(["ks1", "ks2", "s2"]);
  });

  it.each([["threat_rechecks", "ks1"], ["exposure_rechecks", "s2"]])("still names the other kind when %s can't be read", async (table, left) => {
    const db = memoryDb({ threat_rechecks: [recheck], exposure_rechecks: [kev] });
    db.fail({ table, op: "select", message: "none", code: "42P01" });
    expect([...(await recentRecheckRuns(db.client, "o1")).scanIds]).toEqual([left]);
  });
});

describe("findPreviousFindings", () => {
  it.each(["threat_rechecks", "exposure_rechecks"])("compares with the last full scan, not a recheck in between (%s)", async (table) => {
    const scan = (id: string, title: string) => ({ id, target_url: "https://a.example", scan_results: [{ results: { findings: [{ title }] } }] });
    const db = memoryDb({ [table]: [recheck] });
    // The in-memory database has no joins, so the scans query is answered here, newest first.
    const scans: Record<string, unknown> = { then: (done: (v: unknown) => unknown) => done({ data: [scan("s2", "recheck"), scan("s1", "full")], error: null }) };
    for (const m of ["select", "eq", "neq", "lt", "ilike", "order", "limit"]) scans[m] = () => scans;
    const client = { from: (name: string) => (name === "scans" ? scans : db.client.from(name)) };
    expect(await findPreviousFindings(client as never, "o1", "s3", "https://a.example", at(3))).toEqual([{ title: "full" }]);
  });
});
