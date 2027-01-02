import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const m = vi.hoisted(() => ({ gate: vi.fn() }));
vi.mock("./planAccess", async (o) => ({ ...(await o<typeof import("./planAccess")>()), planGate: m.gate }));

import { createFakeDb } from "./assetRegister/testFakeDb";
import { loadLookalikeWork, loadSoftwareWork, saveOtherWork, type OtherWork } from "./otherWork";

const NOW = new Date("2027-01-02T12:00:00Z");
const ME = "me";
const flaw = (id: string, over = {}) => ({ id, cves: [id], severity: "high", exploited: false, summary: "", ...over });
const list = (over = {}) => ({
  id: "l1", owner: ME, name: "Web shop", client_id: null, updated_at: "2027-01-01T00:00:00Z", checked_at: "2027-01-01T00:00:00Z",
  result: {
    checked: 3, exploitedKnown: true, withoutDetails: 0,
    affected: [{ e: "npm", n: "left-pad", v: "1.0.0", flaws: ["F1", "F2"], fixed: "1.0.1" }, { e: "npm", n: "quiet", v: "2.0.0", flaws: ["F3"], fixed: null }],
    flaws: { F1: flaw("F1", { severity: "medium" }), F2: flaw("F2", { severity: "critical", exploited: true }), F3: flaw("F3", { severity: null }) },
  },
  ...over,
});
const db = (over: Record<string, Record<string, unknown>[]> = {}) => createFakeDb({ software_lists: [list(), list({ id: "l9", owner: "other", name: "Theirs" })], software_flaw_statements: [], lookalike_domains: [], other_work: [], ...over });
const aside = (id: string, part: string, version: string) => ({ owner: ME, list_id: "l1", ecosystem: "npm", part, version, flaw_id: id, justification: "component_not_present", detail: "", review_on: "2027-06-01", exploited_when_set: true, updated_at: "2027-01-01T00:00:00Z" });
const first = (work: OtherWork[], title: RegExp) => work.find((w) => title.test(w.title))!;

beforeEach(() => {
  vi.stubEnv("THREAT_WATCH_ENABLED", "true");
  m.gate.mockReset().mockResolvedValue("ok");
});
afterEach(() => vi.unstubAllEnvs());

describe("software parts with known flaws", () => {
  it("lists each affected part once, by its worst flaw, and only this account's", async () => {
    const work = await loadSoftwareWork(db().client, ME, NOW);
    expect(work).toHaveLength(2);
    expect(first(work, /left-pad/)).toMatchObject({ severity: "critical", knownExploited: true, host: "Web shop", state: "open", advice: expect.stringContaining("1.0.1") });
    expect(first(work, /quiet/).note).toMatch(/no severity/i);
  });

  it("leaves out a part whose every flaw was set aside, and ranks by what is left", async () => {
    const work = await loadSoftwareWork(db({ software_flaw_statements: [aside("F3", "quiet", "2.0.0"), aside("F2", "left-pad", "1.0.0")] }).client, ME, NOW);
    expect(work.map((w) => w.severity)).toEqual(["medium"]);
    expect(work[0].knownExploited).toBe(false);
  });

  it("waits for the next parts list after a claimed fix, and says so if the part is still in it", async () => {
    const fake = db();
    const subject = first(await loadSoftwareWork(fake.client, ME, NOW), /left-pad/).subject;
    await saveOtherWork(fake.client, { owner: ME, kind: "software", subject, by: ME, change: { status: "fixed" }, now: NOW });
    expect(first(await loadSoftwareWork(fake.client, ME, NOW), /left-pad/)).toMatchObject({ state: "fixed_unchecked", fixFailed: false });
    fake.tables.software_lists[0].updated_at = "2027-01-03T00:00:00Z";
    expect(first(await loadSoftwareWork(fake.client, ME, NOW), /left-pad/)).toMatchObject({ state: "in_progress", fixFailed: true });
  });

  it("has nothing to say for a list never checked, or a plan without it", async () => {
    expect(await loadSoftwareWork(db({ software_lists: [list({ result: null })] }).client, ME, NOW)).toEqual([]);
    m.gate.mockResolvedValue("denied");
    expect(await loadSoftwareWork(db().client, ME, NOW)).toEqual([]);
  });

  it("fails out loud when a read or the plan check fails", async () => {
    for (const table of ["software_lists", "software_flaw_statements", "other_work"]) {
      const fake = db();
      fake.failures[table] = { message: "down" };
      await expect(loadSoftwareWork(fake.client, ME, NOW), table).rejects.toThrow("down");
    }
    m.gate.mockResolvedValue("error");
    await expect(loadSoftwareWork(db().client, ME, NOW)).rejects.toThrow();
  });
});

describe("lookalike domains", () => {
  const row = (candidate_domain: string, case_status: string, over = {}) => ({ owner: ME, target_domain: "example.test", candidate_domain, technique: "omission", first_seen_at: "2026-12-01T00:00:00Z", case_status, reopened_at: null, ...over });
  it("lists the ones still to deal with, with a reported one under way", async () => {
    const fake = db({ lookalike_domains: [row("exmple.test", "new"), row("examle.test", "reported"), row("down.test", "down"), row("ours.test", "ours"), row("no.test", "unrelated"), row("theirs.test", "new", { owner: "other" })] });
    const work = await loadLookalikeWork(fake.client, ME);
    expect(Object.fromEntries(work.map((w) => [w.subject, w.state]))).toEqual({ "exmple.test": "open", "examle.test": "in_progress" });
    expect(work[0].host).toBe("example.test");
  });

  it("says when one came back after being taken down", async () => {
    const work = await loadLookalikeWork(db({ lookalike_domains: [row("exmple.test", "new", { reopened_at: "2027-01-01T00:00:00Z" })] }).client, ME);
    expect(work[0].returned).toBe(true);
  });
});

describe("saveOtherWork", () => {
  it("changes only what it was asked to, in one row", async () => {
    const fake = db();
    const at = { owner: ME, kind: "lookalike" as const, subject: "exmple.test", by: ME, now: NOW };
    await saveOtherWork(fake.client, { ...at, change: { assignee: "sam" } });
    await saveOtherWork(fake.client, { ...at, change: { due_on: "2027-02-01" } });
    expect(fake.tables.other_work).toHaveLength(1);
    expect(fake.tables.other_work[0]).toMatchObject({ assignee: "sam", due_on: "2027-02-01", status: "open" });
  });
});
