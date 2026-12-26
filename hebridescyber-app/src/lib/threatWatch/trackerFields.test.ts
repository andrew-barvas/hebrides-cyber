import { describe, expect, it } from "vitest";
import { compactFacts, readDeviceFacts } from "./assets";
import type { ExposureRow } from "./reconcile";
import { agentPatchedDate, needsOpenedAt, trackerInsert, trackerPatch } from "./trackerFields";

const NOW = "2026-12-15T06:00:00.000Z";
const POLICY = { critical: 15, high: 30, medium: 90 };
const KEV = { severity: "high" as const, kevDateAdded: "2026-12-01" };
const CURATED = { severity: "high" as const, kevDateAdded: null };
const prior = (over: Partial<ExposureRow> = {}): ExposureRow => ({
  id: "e1", threat_id: "t1", asset_id: "a1", verdict: "exposed", confidence: "high", reason: "kb_missing", evidence: {}, evidence_hash: "h", catalogue_version: 1,
  status: "open", check_error: null, first_seen_at: "2026-12-10T00:00:00.000Z", last_checked_at: NOW, last_changed_at: NOW, verified_at: null, patched_at: null, due_at: "2026-12-24T00:00:00.000Z", sla_breached_at: null, accepted_until: null, ...over,
});
const evidence = { source: "device_agent", observed: { kb: "KB5042222" }, ruleId: "kb", catalogueVersion: 1, observedAt: NOW };
const inventory = (hotfixes: Array<Record<string, unknown>>) => ({ os: { family: "windows", name: "w", version: "10", build: "1" }, software_checked: true, software: [], hotfixes });
const device = readDeviceFacts(inventory([{ id: "KB5042222", installed_on: "2026-12-12" }, { id: "KB5000001", installed_on: "" }]))!;

describe("trackerInsert", () => {
  it("gives an open row its deadline, and one with nothing to fix none", () => {
    expect(trackerInsert("open", KEV, NOW, POLICY).due_at).toBe("2026-12-29T06:00:00.000Z");
    expect(trackerInsert("open", CURATED, NOW, POLICY).due_at).toBe("2027-01-14T06:00:00.000Z");
    expect(trackerInsert(null, KEV, NOW, POLICY).due_at).toBeNull();
  });
});

describe("trackerPatch", () => {
  it("an exposure that comes back starts clean, with a new deadline", () => {
    const back = prior({ status: "verified_fixed", verified_at: "2026-11-01T00:00:00.000Z", patched_at: "2026-11-01T00:00:00.000Z", sla_breached_at: "2026-10-01T00:00:00.000Z" });
    const { patch } = trackerPatch(back, { status: "open" }, { threat: KEV, policy: POLICY, now: NOW });
    expect(patch).toEqual({ due_at: "2026-12-29T06:00:00.000Z", sla_breached_at: null, verified_at: null, patched_at: null, accepted_until: null });
  });

  it("a statement new evidence disproved goes, with a new deadline", () => {
    const marked = prior({ status: "not_affected", vex_justification: "component_not_present", vex_detail: "Not installed here at all." });
    const { patch } = trackerPatch(marked, { status: "open" }, { threat: KEV, policy: POLICY, now: NOW });
    expect(patch).toEqual({ due_at: "2026-12-29T06:00:00.000Z", sla_breached_at: null, verified_at: null, patched_at: null, accepted_until: null, vex_justification: null, vex_detail: null });
  });

  it("one that was only out of sight keeps the deadline it had", () => {
    const back = (closedAt: string) => prior({ status: "no_longer_seen", last_changed_at: closedAt, patched_at: "2026-12-11T00:00:00.000Z", sla_breached_at: "2026-12-12T00:00:00.000Z" });
    // No due_at or sla_breached_at in the patch: both stand. The patch date was wrong.
    expect(trackerPatch(back("2026-12-13T00:00:00.000Z"), { status: "open" }, { threat: KEV, policy: POLICY, now: NOW }).patch).toEqual({ verified_at: null, patched_at: null, accepted_until: null });
    expect(trackerPatch(back("2026-10-01T00:00:00.000Z"), { status: "open" }, { threat: KEV, policy: POLICY, now: NOW }).patch).toMatchObject({ due_at: "2026-12-29T06:00:00.000Z", sla_breached_at: null });
  });

  it("takes the patched date from the agent when the check confirms the fix", () => {
    const { patch, events } = trackerPatch(prior(), { status: "verified_fixed", evidence }, { threat: KEV, policy: POLICY, now: NOW, device });
    expect(patch).toEqual({ patched_at: "2026-12-12T00:00:00.000Z" });
    expect(events).toEqual([{ kind: "patched_recorded", from_value: null, to_value: null, detail: { patched_at: "2026-12-12T00:00:00.000Z", source: "device_agent" } }]);
  });

  it("keeps the customer's own date, and guesses nothing", () => {
    expect(trackerPatch(prior({ patched_at: NOW }), { status: "verified_fixed", evidence }, { threat: KEV, policy: POLICY, now: NOW, device }).patch).toEqual({});
    expect(trackerPatch(prior(), { status: "verified_fixed", evidence }, { threat: KEV, policy: POLICY, now: NOW }).patch).toEqual({});
    expect(trackerPatch(prior(), { status: "no_longer_seen", evidence }, { threat: KEV, policy: POLICY, now: NOW, device }).events).toEqual([]);
    expect(agentPatchedDate(evidence, { ...device, hotfixDates: { KB5042222: "2027-01-01" } }, NOW)).toBeNull();
    expect(agentPatchedDate(evidence, { ...device, hotfixDates: { KB5042222: "2026-99-99" } }, NOW)).toBeNull();
    expect(agentPatchedDate({}, device, NOW)).toBeNull();
  });

  it("clears an acceptance's end date when the exposure closes by itself", () => {
    expect(trackerPatch(prior({ status: "risk_accepted", accepted_until: NOW }), { status: "no_longer_seen" }, { threat: KEV, policy: POLICY, now: NOW }).patch).toEqual({ accepted_until: null });
  });

  it("gives rows from before the tracker a deadline from when they opened, else from when they were first seen", () => {
    expect(needsOpenedAt(prior({ due_at: null }), CURATED)).toBe(true);
    expect(trackerPatch(prior({ due_at: null }), {}, { threat: KEV, policy: POLICY, now: NOW, openedAt: "2026-12-14T00:00:00.000Z" }).patch).toEqual({ due_at: "2026-12-28T00:00:00.000Z" });
    expect(trackerPatch(prior({ due_at: null }), {}, { threat: KEV, policy: POLICY, now: NOW }).patch).toEqual({ due_at: "2026-12-24T00:00:00.000Z" });
    expect(trackerPatch(prior({ due_at: null, status: null }), {}, { threat: KEV, policy: POLICY, now: NOW }).patch).toEqual({});
  });

  it("brings the deadline forward when the threat joins KEV, unless it opened since", () => {
    const row = prior({ first_seen_at: "2026-11-25T00:00:00.000Z", due_at: "2026-12-25T00:00:00.000Z" });
    expect(needsOpenedAt(row, KEV)).toBe(true);
    expect(trackerPatch(row, {}, { threat: KEV, policy: POLICY, now: NOW, openedAt: row.first_seen_at }).patch).toEqual({ due_at: "2026-12-15T00:00:00.000Z" });
    expect(trackerPatch(row, {}, { threat: KEV, policy: POLICY, now: NOW, openedAt: "2026-12-11T00:00:00.000Z" }).patch).toEqual({});
    expect(trackerPatch(row, {}, { threat: KEV, policy: POLICY, now: NOW }).patch).toEqual({});
    // It opened after the listing: 14 days from then is as late as it gets.
    expect(trackerPatch({ ...row, due_at: "2027-01-10T00:00:00.000Z" }, {}, { threat: KEV, policy: POLICY, now: NOW, openedAt: "2026-12-11T00:00:00.000Z" }).patch).toEqual({ due_at: "2026-12-25T00:00:00.000Z" });
    expect(needsOpenedAt(row, CURATED)).toBe(false);
    expect(needsOpenedAt({ ...row, status: "verified_fixed" }, KEV)).toBe(false);
  });
});

describe("hotfix dates", () => {
  it("are read from the agent's report but never stored on the asset", () => {
    expect(device.hotfixDates).toEqual({ KB5042222: "2026-12-12" });
    expect(compactFacts({ device }).device).not.toHaveProperty("hotfixDates");
  });
});
