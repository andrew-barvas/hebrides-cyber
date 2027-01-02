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

  it("doesn't call it fixed because a different product in the same threat is on a safe version", () => {
    const NODE = rule({ id: "web-node", source: "web_tech", product: "Node.js", vulnerable_if: { version_in: [{ endExcluding: "18.0.0" }] } });
    const look = (web: Parameters<typeof webHost>[0]) => evaluateThreat({ version: 1, rules: [APACHE, NODE] }, [webHost(web)])[0];
    const node = { tech: "Node.js", version: "20.1.0" };
    const first = apply(null, look([{ tech: "Apache", version: "2.4.58" }, node]), T0).row;
    expect(apply(first, look([node]), T1).row.status).toBe("no_longer_seen");
    expect(apply(first, look([{ tech: "Apache", version: "2.4.62" }, node]), T1).row.status).toBe("verified_fixed");
  });

  it("doesn't call it fixed when one of the affected ranges can't be compared", () => {
    const odd = rule({ id: "web-odd", source: "web_tech", product: "Apache", vulnerable_if: { version_in: [{ endExcluding: "2.4.60" }, { startIncluding: "2.5.0", endExcluding: "2.5.9zz!" }] } });
    const look = (version: string) => evaluateThreat({ version: 1, rules: [odd] }, [webHost([{ tech: "Apache", version }])])[0];
    const first = apply(null, look("2.4.58"), T0).row;
    expect(first.status).toBe("open");
    expect(apply(first, look("2.5.3"), T1).row.status).toBe("no_longer_seen");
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

  it("a failing check keeps the day it started failing, whatever the reason becomes", () => {
    const first = apply(null, assess("2.4.58"), T0).row;
    const broken = apply(first, failed(), T1).row;
    expect(apply(broken, failed("another note"), "2026-12-18T00:00:00.000Z").row.check_error).toEqual({ reason: "source_failed", note: "another note", at: T1 });
    const unread = apply(null, failed(), T0).row;
    expect(apply(unread, failed("another note"), T1).row.last_changed_at).toBe(T0);
  });

  it("an error page can't close an open exposure, but can show a fixed version", () => {
    const onErrorPage = (version: string | null, tech = "nginx"): Assessment =>
      evaluateThreat({ version: 1, rules: [APACHE] }, [{ ...webHost([{ tech, version }]), inconclusive: "h answered the last scan with an error page (403)" }])[0];
    const first = apply(null, assess("2.4.58"), T0).row;
    const blocked = apply(first, onErrorPage(null), T1);
    expect(blocked.row).toMatchObject({ verdict: "exposed", status: "open", check_error: { reason: "source_failed", note: "h answered the last scan with an error page (403)" } });
    expect(blocked.events).toEqual(["check_failed"]);
    expect(apply(first, onErrorPage("2.4.62", "Apache"), T1).row.status).toBe("verified_fixed");
    // With nothing open there's nothing to hold open.
    expect(apply(null, onErrorPage(null), T0).row).toMatchObject({ verdict: "not_seen", status: null });
  });

  it("scripts that couldn't be read can't close a library's exposure, and say nothing about anything else", () => {
    const JQUERY = rule({ id: "web-jquery", source: "web_tech", product: "jQuery", vulnerable_if: { version_in: [{ endExcluding: "3.5.0" }] } });
    const look = (r: typeof JQUERY, web: Parameters<typeof webHost>[0], unreadTech?: string[]) => evaluateThreat({ version: 1, rules: [r] }, [{ ...webHost(web), ...(unreadTech ? { unreadTech } : {}) }])[0];
    const first = apply(null, look(JQUERY, [{ tech: "jQuery", version: "3.4.1" }]), T0).row;
    const half = apply(first, look(JQUERY, [{ tech: "nginx" }], ["jquery"]), T1);
    expect(half.row).toMatchObject({ verdict: "exposed", status: "open", check_error: { reason: "source_failed" } });
    expect(apply(first, look(JQUERY, [{ tech: "jQuery", version: "3.7.1" }], ["jQuery"]), T1).row.status).toBe("verified_fixed");
    expect(apply(first, look(JQUERY, [{ tech: "nginx" }]), T1).row.status).toBe("no_longer_seen");
    const apache = apply(null, assess("2.4.58"), T0).row;
    expect(apply(apache, look(APACHE, [{ tech: "nginx" }], ["jQuery"]), T1).row.status).toBe("no_longer_seen");
  });

  it("reopens a confirmed fix when an affected version returns that we can't be sure of", () => {
    const sure = apply(apply(null, assess("2.4.58"), T0).row, assess("2.4.62"), T1).row;
    expect(sure.status).toBe("verified_fixed");
    const packaged = evaluateThreat({ version: 1, rules: [APACHE] }, [webHost([{ tech: "Apache", version: "2.4.58", packagedBy: "Ubuntu" }])])[0];
    expect(packaged.reason).toBe("distro_packaged");
    expect(apply(sure, packaged, "2026-12-15T00:00:00.000Z")).toMatchObject({ row: { verdict: "possibly_exposed", status: "open" }, events: ["verdict_changed", "reopened"] });
    // Hiding the version isn't the affected version coming back.
    expect(apply(sure, assess(null), "2026-12-15T00:00:00.000Z").row.status).toBe("verified_fixed");
  });

  it("newer evidence that still shows it Exposed undoes a claimed patch", () => {
    const seen = (observedAt: string): Assessment => {
      const a = assess("2.4.58");
      return { ...a, evidence: { ...a.evidence, observedAt } };
    };
    const patched: ExposureRow = { ...apply(null, assess("2.4.58"), T0).row, status: "patched_unverified", patched_at: T0, last_changed_at: T0 };
    // Collected before they patched it: says nothing.
    expect(planExposure(patched, seen("2026-12-13T00:00:00.000Z"), T1)).toEqual({ action: "touch" });
    const undone = apply(patched, seen("2026-12-14T03:00:00.000Z"), T1);
    expect(undone.row).toMatchObject({ status: "in_progress", patched_at: null, last_changed_at: T1 });
    expect(undone.events).toEqual(["status_changed", "patched_recorded"]);
    // A date on one that's still open goes too, without moving it.
    const open = apply({ ...patched, status: "open" }, seen("2026-12-14T03:00:00.000Z"), T1);
    expect(open.row).toMatchObject({ status: "open", patched_at: null });
    expect(open.events).toEqual(["patched_recorded"]);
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

describe("planExposure: not affected statements (phase 7b)", () => {
  const marked = (): ExposureRow => ({ ...apply(null, assess("2.4.58"), T0).row, status: "not_affected", vex_justification: "vulnerable_code_not_in_execute_path", vex_detail: "The module is never loaded." });

  it("the same Exposed evidence leaves the statement standing", () => {
    const again = apply(marked(), assess("2.4.58"), T1);
    expect(again.row.status).toBe("not_affected");
    expect(again.events).toEqual([]);
  });

  it("new Exposed evidence reopens it (trackerFields.ts clears the statement)", () => {
    const reopened = apply(marked(), assess("2.4.59"), T1);
    expect(reopened.row.status).toBe("open");
    expect(reopened.events).toContain("reopened");
  });

  it("a failed check, Possibly exposed or Not seen never moves it", () => {
    for (const a of [failed(), assess(null), absent(), assess("2.4.62")]) expect(apply(marked(), a, T1).row.status).toBe("not_affected");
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
