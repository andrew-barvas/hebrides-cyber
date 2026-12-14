import { describe, expect, it } from "vitest";
import { device, rule, webHost, windowsDevice } from "../../../bench/threatWatch/fixtures";
import { evaluateThreat, type Assessment } from "./engine";
import { emptyCounts, planExposure, sameCounts, summarise, type ExposureRow } from "./reconcile";

const T0 = "2026-12-14T00:00:00.000Z";
const T1 = "2026-12-14T06:00:00.000Z";
const APACHE = rule({ id: "web-apache", source: "web_tech", product: "Apache", vulnerable_if: { version_in: [{ endExcluding: "2.4.60" }] } });
const KB = rule({ id: "kb", source: "agent_software", product: "Exchange", vulnerable_if: { kb_missing_any: ["KB5042222"] }, fixed_if: { kb_present_any: ["KB5042222"] } });

const assess = (version: string | null, catalogueVersion = 1): Assessment => evaluateThreat({ version: catalogueVersion, rules: [APACHE] }, [webHost([{ tech: "Apache", version }])])[0];
const failed = (note = "the scan failed"): Assessment => evaluateThreat({ version: 1, rules: [APACHE] }, [webHost([], { state: "error", note })])[0];
const absent = (): Assessment => evaluateThreat({ version: 1, rules: [APACHE] }, [webHost([{ tech: "nginx" }])])[0];

/** Apply a plan to a row, as the runner does. */
function apply(row: ExposureRow | null, a: Assessment, now: string): { row: ExposureRow; events: string[]; action: string } {
  const plan = planExposure(row, a, now);
  if (plan.action === "insert") return { row: { id: "e1", threat_id: "t1", asset_id: "a1", ...plan.row }, events: plan.events.map((e) => e.kind), action: "insert" };
  if (plan.action === "touch") return { row: { ...row!, last_checked_at: now }, events: [], action: "touch" };
  return { row: { ...row!, ...plan.patch, last_checked_at: now }, events: plan.events.map((e) => e.kind), action: "update" };
}

describe("planExposure", () => {
  it("inserts a new Exposed record, opened, with its events", () => {
    const { row, events, action } = apply(null, assess("2.4.58"), T0);
    expect(action).toBe("insert");
    expect(row).toMatchObject({ verdict: "exposed", status: "open", first_seen_at: T0, last_changed_at: T0, check_error: null, verified_at: null });
    expect(events).toEqual(["first_assessed", "opened"]);
  });

  it("inserts a first Not seen quietly, with no status", () => {
    const { row, events } = apply(null, absent(), T0);
    expect(row).toMatchObject({ verdict: "not_seen", status: null });
    expect(events).toEqual([]);
  });

  it("re-running with the same evidence changes nothing but last_checked_at", () => {
    const first = apply(null, assess("2.4.58"), T0).row;
    const plan = planExposure(first, assess("2.4.58"), T1);
    expect(plan).toEqual({ action: "touch" });
    // A republish with the same rules only moves the catalogue version, with no event.
    expect(planExposure(first, assess("2.4.58", 2), T1)).toEqual({ action: "update", patch: { catalogue_version: 2 }, events: [] });
  });

  it("logs a verdict change, and an evidence change when only the evidence moved", () => {
    const first = apply(null, assess("2.4.58"), T0).row;
    const moved = apply(first, assess("2.4.59"), T1);
    expect(moved.events).toEqual(["evidence_changed"]);
    expect(moved.row.last_changed_at).toBe(T1);
    const possibly = apply(first, assess(null), T1);
    expect(possibly.events).toEqual(["verdict_changed"]);
    expect(possibly.row).toMatchObject({ verdict: "possibly_exposed", status: "open" });
  });

  it("closes as No longer seen when the product disappears, and verifies on a fixed version", () => {
    const first = apply(null, assess("2.4.58"), T0).row;
    expect(apply(first, absent(), T1)).toMatchObject({ row: { verdict: "not_seen", status: "no_longer_seen" }, events: ["verdict_changed", "closed"] });
    const fixed = apply(first, assess("2.4.62"), T1);
    expect(fixed.row).toMatchObject({ verdict: "not_seen", status: "verified_fixed", verified_at: T1 });
    expect(fixed.events).toEqual(["verdict_changed", "verified"]);
  });

  it("a failed source never closes or downgrades an Exposed record", () => {
    const first = apply(null, assess("2.4.58"), T0).row;
    const broken = apply(first, failed(), T1);
    expect(broken.row).toMatchObject({ verdict: "exposed", status: "open", evidence_hash: first.evidence_hash, last_changed_at: T0 });
    expect(broken.row.check_error).toEqual({ reason: "source_failed", note: "the scan failed", at: T1 });
    expect(broken.events).toEqual(["check_failed"]);
    // The same failure again is not news.
    expect(planExposure(broken.row, failed(), "2026-12-14T12:00:00.000Z")).toEqual({ action: "touch" });
    // A different failure is logged once more.
    expect(apply(broken.row, failed("another note"), T1).events).toEqual(["check_failed"]);
    // And the next good look clears it.
    const back = apply(broken.row, assess("2.4.58"), "2026-12-14T18:00:00.000Z");
    expect(back.row.check_error).toBeNull();
    expect(back.events).toEqual(["check_recovered"]);
  });

  it("a failed source turns Not seen into Couldn't check without touching the status", () => {
    const first = apply(null, assess("2.4.58"), T0).row;
    const closed = apply(first, absent(), T1).row;
    const broken = apply(closed, failed(), "2026-12-14T12:00:00.000Z");
    expect(broken.row).toMatchObject({ verdict: "error", reason: "source_failed", status: "no_longer_seen" });
    expect(broken.events).toEqual(["verdict_changed"]);
    expect(planExposure(broken.row, failed(), "2026-12-15T00:00:00.000Z")).toEqual({ action: "touch" });
    const otherNote = apply(broken.row, failed("a different reason"), T1);
    expect(otherNote.events).toEqual(["evidence_changed"]);
    const republished = evaluateThreat({ version: 4, rules: [APACHE] }, [webHost([], { state: "error", note: "the scan failed" })])[0];
    expect(planExposure(broken.row, republished, T1)).toEqual({ action: "update", patch: { catalogue_version: 4 }, events: [] });
  });

  it("verifies a device fix from the update list and reopens when it is exposed again", () => {
    const sw = [{ name: "Microsoft Exchange Server", version: "15.2" }];
    const missing = evaluateThreat({ version: 1, rules: [KB] }, [device(windowsDevice({ software: sw }))])[0];
    const present = evaluateThreat({ version: 1, rules: [KB] }, [device(windowsDevice({ software: sw, hotfixes: ["KB5042222"] }))])[0];
    const open = apply(null, missing, T0).row;
    const fixed = apply(open, present, T1).row;
    expect(fixed.status).toBe("verified_fixed");
    const again = apply(fixed, missing, "2026-12-15T00:00:00.000Z");
    expect(again.row.status).toBe("open");
    expect(again.events).toEqual(["verdict_changed", "reopened"]);
  });
});

describe("summarise", () => {
  it("counts verdicts, confirmed fixes and failed checks on affected records", () => {
    const c = summarise([
      { verdict: "exposed", status: "open", check_error: null },
      { verdict: "exposed", status: "open", check_error: { reason: "source_failed", note: null, at: T0 } },
      { verdict: "possibly_exposed", status: "open", check_error: null },
      { verdict: "not_seen", status: "verified_fixed", check_error: null },
      { verdict: "not_seen", status: null, check_error: null },
      { verdict: "error", status: null, check_error: null },
    ]);
    expect(c).toEqual({ exposed: 2, possibly: 1, not_seen: 2, error: 1, fixed: 1, check_failed: 1 });
    expect(sameCounts(c, { ...c })).toBe(true);
    expect(sameCounts(c, emptyCounts())).toBe(false);
    expect(summarise([])).toEqual(emptyCounts());
  });
});
