import { describe, expect, it } from "vitest";
import { planLifecycleSync, scanCoverage, type LifecycleDbRow } from "./findingLifecycle";
import {
  BOARD_COLUMNS,
  FINDING_STATUSES,
  FINDING_STATUS_HINTS,
  FINDING_STATUS_LABELS,
  SETTABLE_STATUSES,
  THREAT_EXPOSURE_STATUS_ALIGNMENT,
  WORK_STATUSES,
  allowedTargets,
  boardColumnOf,
  effectiveStatus,
  isFindingStatus,
  isWorkStatus,
  needsReason,
  planStatusWrite,
  statusKind,
  transitionProblem,
  type FindingStatus,
  type StatusInputs,
} from "./findingStatus";
import { TRIAGE_STATES } from "./findingTriage";

const NOW = new Date("2026-12-14T12:00:00.000Z");
const iso = (offsetDays: number) => new Date(NOW.getTime() + offsetDays * 86_400_000).toISOString();

describe("vocabulary", () => {
  it("lists every status once, with a label and a hint", () => {
    expect(new Set(FINDING_STATUSES).size).toBe(FINDING_STATUSES.length);
    expect(FINDING_STATUSES).toHaveLength(9);
    for (const s of FINDING_STATUSES) {
      expect(FINDING_STATUS_LABELS[s]).toBeTruthy();
      expect(FINDING_STATUS_HINTS[s]).toBeTruthy();
    }
  });

  it("never lets a person set resolved", () => {
    expect(SETTABLE_STATUSES).not.toContain("resolved");
    expect(SETTABLE_STATUSES).toHaveLength(8);
  });

  it("classifies statuses", () => {
    expect(statusKind("open")).toBe("open");
    expect(statusKind("resolved")).toBe("resolved");
    for (const s of WORK_STATUSES) expect(statusKind(s)).toBe("work");
    for (const s of TRIAGE_STATES) expect(statusKind(s)).toBe("triage");
    expect(needsReason("not_applicable")).toBe(true);
    expect(needsReason("in_progress")).toBe(false);
    expect(isWorkStatus("mitigated")).toBe(true);
    expect(isWorkStatus("snoozed")).toBe(false);
    expect(isWorkStatus(3)).toBe(false);
    expect(isFindingStatus("awaiting_validation")).toBe(true);
    expect(isFindingStatus("fixed")).toBe(false);
  });
});

describe("transitionProblem", () => {
  const ok = { reason: "Handled by the WAF rule", expiresAt: null };

  it("allows every move between settable statuses with the right input", () => {
    for (const from of SETTABLE_STATUSES) {
      for (const to of SETTABLE_STATUSES) {
        if (from === to) continue;
        const change = to === "snoozed" ? { reason: ok.reason, expiresAt: iso(7) } : needsReason(to) ? ok : {};
        expect(transitionProblem(from, to, change, NOW), `${from} -> ${to}`).toBeNull();
      }
    }
  });

  it("refuses moving a resolved finding, or resolving one by hand", () => {
    expect(transitionProblem("resolved", "open", {}, NOW)?.code).toBe("resolved_by_scan");
    expect(transitionProblem("resolved", "in_progress", {}, NOW)?.code).toBe("resolved_by_scan");
    expect(transitionProblem("awaiting_validation", "resolved", {}, NOW)?.code).toBe("scanner_only");
    expect(transitionProblem("open", "resolved", {}, NOW)?.message).toMatch(/Only a scan/);
  });

  it("refuses a move to the status it already has", () => {
    expect(transitionProblem("in_progress", "in_progress", {}, NOW)?.code).toBe("unchanged");
    expect(transitionProblem("accepted_risk", "accepted_risk", ok, NOW)?.message).toBe("It is already Accepted / authorised.");
  });

  it("needs a reason of the right length for every triage state", () => {
    for (const to of TRIAGE_STATES) {
      expect(transitionProblem("open", to, { reason: "  ab ", expiresAt: iso(7) }, NOW)?.code).toBe("reason");
      expect(transitionProblem("open", to, { expiresAt: iso(7) }, NOW)?.code).toBe("reason");
      expect(transitionProblem("open", to, { reason: "x".repeat(2001), expiresAt: iso(7) }, NOW)?.code).toBe("reason");
    }
  });

  it("checks expiries the way triage does", () => {
    expect(transitionProblem("open", "snoozed", { reason: "later" }, NOW)?.message).toBe("expiresAt: a snooze needs an expiry date");
    expect(transitionProblem("open", "accepted_risk", { reason: "fine", expiresAt: iso(-1) }, NOW)?.code).toBe("expiry");
    expect(transitionProblem("open", "accepted_risk", { reason: "fine", expiresAt: iso(30) }, NOW)).toBeNull();
  });

  it("refuses an expiry on a work status or open", () => {
    expect(transitionProblem("open", "in_progress", { expiresAt: iso(3) }, NOW)?.code).toBe("expiry");
    expect(transitionProblem("in_progress", "open", { expiresAt: iso(3) }, NOW)?.code).toBe("expiry");
  });

  it("lists the allowed targets", () => {
    expect(allowedTargets("resolved")).toEqual([]);
    expect(allowedTargets("open")).toEqual(SETTABLE_STATUSES.filter((s) => s !== "open"));
    expect(allowedTargets("mitigated")).not.toContain("mitigated");
    expect(allowedTargets("mitigated")).not.toContain("resolved");
  });
});

describe("planStatusWrite", () => {
  it("keeps one status per finding", () => {
    expect(planStatusWrite("in_progress", {})).toEqual({ upsertTriage: null, upsertWork: "in_progress", deleteTriage: true, deleteWork: false });
    expect(planStatusWrite("snoozed", { reason: "  next sprint ", expiresAt: iso(7) })).toEqual({
      upsertTriage: { state: "snoozed", reason: "next sprint", expiresAt: iso(7) },
      upsertWork: null,
      deleteTriage: false,
      deleteWork: true,
    });
    expect(planStatusWrite("not_applicable", {}).upsertTriage).toEqual({ state: "not_applicable", reason: "", expiresAt: null });
    expect(planStatusWrite("open", {})).toEqual({ upsertTriage: null, upsertWork: null, deleteTriage: true, deleteWork: true });
  });
});

describe("effectiveStatus", () => {
  const openLifecycle = { resolved_at: null, last_seen_at: iso(-2) };

  it("is open with nothing set", () => {
    expect(effectiveStatus({ lifecycle: openLifecycle, triage: null, work: null }, NOW)).toEqual({ status: "open", since: null, previous: null, stillDetected: false });
    expect(effectiveStatus({ lifecycle: null, triage: null, work: null }, NOW).status).toBe("open");
  });

  it("puts active triage ahead of a work status", () => {
    const s = effectiveStatus(
      { lifecycle: openLifecycle, triage: { state: "false_positive", expires_at: null, updated_at: iso(-1) }, work: { status: "in_progress", set_at: iso(-3) } },
      NOW
    );
    expect(s).toEqual({ status: "false_positive", since: iso(-1), previous: null, stillDetected: false });
  });

  it("falls back to the work status once a snooze expires", () => {
    const s = effectiveStatus(
      { lifecycle: openLifecycle, triage: { state: "snoozed", expires_at: iso(-1), updated_at: iso(-8) }, work: { status: "mitigated", set_at: iso(-9) } },
      NOW
    );
    expect(s.status).toBe("mitigated");
  });

  it("ignores rows with an unknown state", () => {
    const s = effectiveStatus(
      { lifecycle: openLifecycle, triage: { state: "bogus" as never, expires_at: null, updated_at: iso(-1) }, work: { status: "bogus" as never, set_at: iso(-1) } },
      NOW
    );
    expect(s.status).toBe("open");
  });

  it("flags a work status that a later scan still saw", () => {
    const set = { status: "awaiting_validation" as const, set_at: iso(-3) };
    expect(effectiveStatus({ lifecycle: { resolved_at: null, last_seen_at: iso(-1) }, triage: null, work: set }, NOW).stillDetected).toBe(true);
    expect(effectiveStatus({ lifecycle: { resolved_at: null, last_seen_at: iso(-4) }, triage: null, work: set }, NOW).stillDetected).toBe(false);
    expect(effectiveStatus({ lifecycle: { resolved_at: null, last_seen_at: "not a date" }, triage: null, work: set }, NOW).stillDetected).toBe(false);
    expect(effectiveStatus({ lifecycle: null, triage: null, work: set }, NOW).stillDetected).toBe(false);
  });

  it("lets a scan's resolution win, keeping what the finding had", () => {
    const s = effectiveStatus(
      { lifecycle: { resolved_at: iso(-1), last_seen_at: iso(-5) }, triage: null, work: { status: "awaiting_validation", set_at: iso(-3) } },
      NOW
    );
    expect(s).toEqual({ status: "resolved", since: iso(-1), previous: "awaiting_validation", stillDetected: false });
    const t = effectiveStatus(
      { lifecycle: { resolved_at: iso(-1), last_seen_at: iso(-5) }, triage: { state: "accepted_risk", expires_at: null, updated_at: iso(-9) }, work: null },
      NOW
    );
    expect(t.previous).toBe("accepted_risk");
    expect(effectiveStatus({ lifecycle: { resolved_at: iso(-1), last_seen_at: null }, triage: null, work: null }, NOW).previous).toBeNull();
  });
});

// The scanner and a person both touch a finding's status. These run the real
// lifecycle planner (findingLifecycle.ts) scan by scan and read the status
// back through effectiveStatus, to pin down that neither undoes the other.
describe("statuses across scans", () => {
  const SITE = { owner: "o1", host: "shop.example" };
  const CHECK = "headers.csp-absent";
  const FULL = scanCoverage({ nuclei: { status: "completed" } });
  const BASE_FAILED = scanCoverage(undefined, { headers: { status: "error" } });

  function scan(existing: LifecycleDbRow[], at: string, seen: boolean, coverage = FULL): LifecycleDbRow[] {
    const changed = planLifecycleSync({
      ...SITE,
      scanId: `scan-${at}`,
      scanAt: at,
      existing,
      current: seen ? [{ checkId: CHECK, severity: "high", title: "CSP missing", source: "base" }] : [],
      coverage,
    });
    const byId = new Map(existing.map((r) => [r.check_id, r]));
    for (const row of changed) byId.set(row.check_id, row);
    return [...byId.values()];
  }

  const status = (rows: LifecycleDbRow[], work: StatusInputs["work"], triage: StatusInputs["triage"] = null) =>
    effectiveStatus({ lifecycle: rows.find((r) => r.check_id === CHECK) ?? null, triage, work }, NOW);

  it("resolves an awaiting-validation finding the next scan no longer sees", () => {
    let rows = scan([], iso(-10), true);
    const work = { status: "awaiting_validation" as const, set_at: iso(-5) };
    expect(status(rows, work).status).toBe("awaiting_validation");
    rows = scan(rows, iso(-2), false);
    expect(status(rows, work)).toMatchObject({ status: "resolved", previous: "awaiting_validation" });
  });

  it("keeps awaiting validation, flagged, when the next scan still sees it", () => {
    let rows = scan([], iso(-10), true);
    const work = { status: "awaiting_validation" as const, set_at: iso(-5) };
    rows = scan(rows, iso(-2), true);
    expect(status(rows, work)).toEqual({ status: "awaiting_validation", since: iso(-5), previous: null, stillDetected: true });
  });

  it("does not resolve it on a scan whose check errored", () => {
    let rows = scan([], iso(-10), true);
    const work = { status: "awaiting_validation" as const, set_at: iso(-5) };
    rows = scan(rows, iso(-2), false, BASE_FAILED);
    expect(status(rows, work)).toMatchObject({ status: "awaiting_validation", stillDetected: false });
  });

  it("brings a mitigated finding back as mitigated, flagged, when it reappears after resolving", () => {
    let rows = scan([], iso(-30), true);
    const work = { status: "mitigated" as const, set_at: iso(-25) };
    rows = scan(rows, iso(-20), false);
    expect(status(rows, work).status).toBe("resolved");
    // Outside the reopen window: a new occurrence, still not silently "open".
    rows = scan(rows, iso(-1), true);
    expect(status(rows, work)).toEqual({ status: "mitigated", since: iso(-25), previous: null, stillDetected: true });
  });

  it("does the same inside the reopen window", () => {
    let rows = scan([], iso(-10), true);
    const work = { status: "in_progress" as const, set_at: iso(-9) };
    rows = scan(rows, iso(-6), false);
    rows = scan(rows, iso(-3), true);
    expect(status(rows, work)).toMatchObject({ status: "in_progress", stillDetected: true });
  });

  it("leaves a triage decision in place across scans that still see it", () => {
    let rows = scan([], iso(-10), true);
    const triage = { state: "not_applicable" as const, expires_at: null, updated_at: iso(-8) };
    rows = scan(rows, iso(-2), true);
    expect(status(rows, null, triage).status).toBe("not_applicable");
  });
});

describe("board columns", () => {
  it("places every status in exactly one column", () => {
    for (const s of FINDING_STATUSES) {
      expect(BOARD_COLUMNS.filter((c) => c.statuses.includes(s)), s).toHaveLength(1);
    }
    expect(boardColumnOf("snoozed")).toBe("closed");
    expect(boardColumnOf("resolved")).toBe("resolved");
    expect(boardColumnOf("mitigated")).toBe("mitigated");
    expect(boardColumnOf("bogus" as FindingStatus)).toBe("open");
  });
});

describe("Threat Watch alignment", () => {
  it("maps every exposure status in THREAT-WATCH.md §4.3 and §4.5 onto a finding status", () => {
    const exposureStatuses = ["open", "in_progress", "patched_unverified", "risk_requested", "risk_accepted", "not_affected", "verified_fixed", "no_longer_seen"];
    expect(Object.keys(THREAT_EXPOSURE_STATUS_ALIGNMENT).sort()).toEqual([...exposureStatuses].sort());
    for (const s of Object.values(THREAT_EXPOSURE_STATUS_ALIGNMENT)) expect(isFindingStatus(s)).toBe(true);
    expect(THREAT_EXPOSURE_STATUS_ALIGNMENT.not_affected).toBe("not_applicable");
    expect(THREAT_EXPOSURE_STATUS_ALIGNMENT.patched_unverified).toBe("awaiting_validation");
  });
});
