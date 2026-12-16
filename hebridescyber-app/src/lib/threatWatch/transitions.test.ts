import { describe, expect, it } from "vitest";
import { CLOSED_STATUSES, EXPOSURE_STATUSES, STATUS_LABELS, transitionExposure, type ExposureStatus } from "./transitions";

const assess = (verdict: "exposed" | "possibly_exposed" | "not_seen" | "error", fixEvidence = false) => ({ type: "assessment" as const, verdict, fixEvidence });
const OPENISH: ExposureStatus[] = ["open", "in_progress", "patched_unverified", "risk_requested", "risk_accepted"];
const NOW = "2026-12-14T00:00:00.000Z";
const days = (n: number) => new Date(Date.parse(NOW) + n * 86_400_000).toISOString();

describe("transitionExposure: engine edges", () => {
  it("newer evidence that disproves a patch moves only a patched exposure back", () => {
    const still = (status: "open" | "patched_unverified") => transitionExposure(status, { type: "assessment", verdict: "exposed", fixEvidence: false, patchDisproved: true });
    expect(still("patched_unverified")).toMatchObject({ ok: true, status: "in_progress", event: { kind: "status_changed", from: "patched_unverified", to: "in_progress" } });
    expect(still("open")).toMatchObject({ ok: true, status: "open", event: null });
    expect(transitionExposure("patched_unverified", { type: "assessment", verdict: "exposed", fixEvidence: false })).toMatchObject({ status: "patched_unverified" });
  });

  it("opens a never-affected record on Exposed or Possibly exposed", () => {
    for (const v of ["exposed", "possibly_exposed"] as const) {
      expect(transitionExposure(null, assess(v))).toEqual({ ok: true, status: "open", event: { kind: "opened", from: null, to: "open" } });
    }
  });

  it("leaves a never-affected record alone on Not seen or Couldn't check", () => {
    expect(transitionExposure(null, assess("not_seen", true))).toEqual({ ok: true, status: null, event: null });
    expect(transitionExposure(null, assess("error"))).toEqual({ ok: true, status: null, event: null });
  });

  it("never moves any status on Couldn't check", () => {
    for (const s of [null, ...EXPOSURE_STATUSES]) expect(transitionExposure(s, assess("error"))).toEqual({ ok: true, status: s, event: null });
  });

  it("verifies an open record on Not seen with fix evidence, and closes it without", () => {
    for (const s of OPENISH) {
      expect(transitionExposure(s, assess("not_seen", true))).toEqual({ ok: true, status: "verified_fixed", event: { kind: "verified", from: s, to: "verified_fixed" } });
      expect(transitionExposure(s, assess("not_seen", false))).toEqual({ ok: true, status: "no_longer_seen", event: { kind: "closed", from: s, to: "no_longer_seen" } });
    }
  });

  it("keeps an open record's status while it is still affected", () => {
    for (const s of OPENISH) expect(transitionExposure(s, assess("possibly_exposed"))).toMatchObject({ status: s });
  });

  it("reopens a verified fix only on Exposed", () => {
    expect(transitionExposure("verified_fixed", assess("exposed"))).toEqual({ ok: true, status: "open", event: { kind: "reopened", from: "verified_fixed", to: "open" } });
    expect(transitionExposure("verified_fixed", assess("possibly_exposed"))).toMatchObject({ status: "verified_fixed" });
    expect(transitionExposure("verified_fixed", assess("not_seen"))).toMatchObject({ status: "verified_fixed" });
  });

  it("reopens a record no longer seen when the evidence returns", () => {
    expect(transitionExposure("no_longer_seen", assess("possibly_exposed"))).toMatchObject({ status: "open", event: { kind: "reopened" } });
    expect(transitionExposure("no_longer_seen", assess("not_seen", true))).toMatchObject({ status: "no_longer_seen" });
  });
});

describe("transitionExposure: people's edges", () => {
  it("allows the listed status moves and refuses the rest", () => {
    expect(transitionExposure("open", { type: "set_status", to: "in_progress", actor: "a" })).toMatchObject({ ok: true, status: "in_progress", event: { kind: "status_changed" } });
    expect(transitionExposure("in_progress", { type: "set_status", to: "open", actor: "a" })).toMatchObject({ ok: true, status: "open" });
    expect(transitionExposure("in_progress", { type: "set_status", to: "patched_unverified", actor: "a" })).toMatchObject({ ok: true });
    expect(transitionExposure("patched_unverified", { type: "set_status", to: "in_progress", actor: "a" })).toMatchObject({ ok: true });
    expect(transitionExposure("patched_unverified", { type: "set_status", to: "open", actor: "a" })).toMatchObject({ ok: false, code: "invalid_transition" });
    expect(transitionExposure("open", { type: "set_status", to: "open", actor: "a" })).toMatchObject({ ok: false, code: "invalid_transition" });
    for (const s of [null, "verified_fixed", "no_longer_seen", "risk_requested", "risk_accepted"] as const) {
      expect(transitionExposure(s, { type: "set_status", to: "in_progress", actor: "a" })).toMatchObject({ ok: false, code: "invalid_transition" });
    }
  });

  it("requests risk acceptance only from an open record", () => {
    for (const s of ["open", "in_progress", "patched_unverified"] as const) {
      expect(transitionExposure(s, { type: "request_risk", actor: "a" })).toMatchObject({ ok: true, status: "risk_requested", event: { kind: "risk_requested" } });
    }
    expect(transitionExposure("verified_fixed", { type: "request_risk", actor: "a" })).toMatchObject({ ok: false, code: "invalid_transition" });
  });

  it("approves risk only by someone else (or a confirmed sole user) and for at most 90 days", () => {
    const decide = (over: Partial<Extract<Parameters<typeof transitionExposure>[1], { type: "decide_risk" }>>) =>
      transitionExposure("risk_requested", { type: "decide_risk", approve: true, actor: "b", requester: "a", acceptedUntil: days(30), now: NOW, ...over });
    expect(decide({})).toMatchObject({ ok: true, status: "risk_accepted", event: { kind: "risk_accepted" } });
    expect(decide({ actor: "a" })).toMatchObject({ ok: false, code: "same_person" });
    expect(decide({ actor: "a", selfApproval: { soleUser: true, confirmed: false } })).toMatchObject({ ok: false, code: "same_person" });
    expect(decide({ actor: "a", selfApproval: { soleUser: true, confirmed: true } })).toMatchObject({ ok: true, status: "risk_accepted" });
    expect(decide({ acceptedUntil: null })).toMatchObject({ ok: false, code: "acceptance_until_required" });
    expect(decide({ acceptedUntil: "not a date" })).toMatchObject({ ok: false, code: "acceptance_until_required" });
    expect(decide({ acceptedUntil: days(91) })).toMatchObject({ ok: false, code: "acceptance_too_long" });
    expect(decide({ acceptedUntil: days(-1) })).toMatchObject({ ok: false, code: "acceptance_too_long" });
    expect(decide({ approve: false })).toMatchObject({ ok: true, status: "open", event: { kind: "risk_rejected" } });
    expect(transitionExposure("open", { type: "decide_risk", approve: true, actor: "b", requester: "a", acceptedUntil: days(5), now: NOW })).toMatchObject({ ok: false, code: "invalid_transition" });
    expect(transitionExposure("open", { type: "decide_risk", approve: false, actor: "b", requester: "a", now: NOW })).toMatchObject({ ok: false });
  });

  it("reopens an accepted risk when the acceptance expires", () => {
    expect(transitionExposure("risk_accepted", { type: "expire_acceptance", acceptedUntil: days(-1), now: NOW })).toMatchObject({ ok: true, status: "open", event: { kind: "acceptance_expired" } });
    expect(transitionExposure("risk_accepted", { type: "expire_acceptance", acceptedUntil: null, now: NOW })).toMatchObject({ status: "open" });
    expect(transitionExposure("risk_accepted", { type: "expire_acceptance", acceptedUntil: days(1), now: NOW })).toEqual({ ok: true, status: "risk_accepted", event: null });
    expect(transitionExposure("open", { type: "expire_acceptance", acceptedUntil: days(-1), now: NOW })).toEqual({ ok: true, status: "open", event: null });
  });
});

describe("labels", () => {
  it("labels every status and counts only the evidence-set ones as closed", () => {
    for (const s of EXPOSURE_STATUSES) expect(STATUS_LABELS[s]).toBeTruthy();
    expect([...CLOSED_STATUSES].sort()).toEqual(["no_longer_seen", "verified_fixed"]);
  });
});
