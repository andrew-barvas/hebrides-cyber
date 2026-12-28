import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { canApproveRisk, decideRiskAcceptance, expireAcceptances, noOtherApprover, requestNotAffected, requestRiskAcceptance, riskActionSchema, SELF_APPROVE_PHRASE, SELF_APPROVED_VEX_NOTE, withdrawStatement } from "./riskAcceptance";
import { memoryDb, type MemoryDb } from "./testDb";

const NOW = new Date("2026-12-15T09:00:00.000Z");
const plus = (days: number) => new Date(NOW.getTime() + days * 86_400_000).toISOString();
const REASON = "The vendor ships the fix in January.";

let db: MemoryDb;
beforeEach(() => {
  db = memoryDb({ threat_exposures: [{ id: "e1", owner: "o1", threat_id: "t1", asset_id: "a1", status: "open", accepted_until: null }], users: [] });
  vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  vi.restoreAllMocks();
});

const exposure = () => db.rows("threat_exposures")[0];
const events = () => db.rows("threat_exposure_events").map((e) => e.kind);
const audits = () => db.rows("audit_logs").map((a) => a.action);
const request = (over = {}) => requestRiskAcceptance(db.client, { ownerId: "o1", actorId: "dev", exposureId: "e1", reason: REASON, until: plus(30), now: NOW, ...over });
const decide = (over = {}) => decideRiskAcceptance(db.client, { ownerId: "o1", actorId: "o1", role: "owner", exposureId: "e1", approve: true, soleUser: false, now: NOW, ...over });

describe("two-person risk acceptance", () => {
  it("one person asks, another approves, and both are on the record", async () => {
    expect(await request()).toEqual({ ok: true, status: "risk_requested" });
    expect(await decide()).toEqual({ ok: true, status: "risk_accepted" });
    expect(exposure()).toMatchObject({ status: "risk_accepted", accepted_until: plus(30) });
    expect(db.rows("threat_risk_acceptances")).toHaveLength(1);
    expect(db.rows("threat_risk_acceptances")[0]).toMatchObject({ owner: "o1", requester: "dev", approver: "o1", reason: REASON, decision: "approved", self_approved: false, expires_at: plus(30), decided_at: NOW.toISOString() });
    expect(events()).toEqual(["risk_requested", "risk_accepted"]);
    expect(audits()).toEqual(["threat_risk.requested", "threat_risk.approved"]);
    expect(db.rows("audit_logs")[1]).toMatchObject({ owner: "o1", actor: "o1", metadata: { requester: "dev", self_approved: false } });
  });

  it("the person who asked can't approve it, whatever they type", async () => {
    await request({ actorId: "o1" });
    expect(await decide()).toMatchObject({ ok: false, status: 409, code: "same_person" });
    expect(await decide({ confirmation: SELF_APPROVE_PHRASE })).toMatchObject({ ok: false, status: 409, code: "same_person" });
    expect(exposure().status).toBe("risk_requested");
  });

  it("a sole user approves their own by typing it, recorded as self-approved", async () => {
    await request({ actorId: "o1" });
    expect(await decide({ soleUser: true })).toMatchObject({ ok: false, status: 409, code: "confirmation_required" });
    expect(await decide({ soleUser: true, confirmation: "yes" })).toMatchObject({ ok: false, code: "confirmation_required" });
    expect(await decide({ soleUser: true, confirmation: " accept the risk " })).toEqual({ ok: true, status: "risk_accepted" });
    expect(db.rows("threat_risk_acceptances")[0]).toMatchObject({ self_approved: true, requester: "o1", approver: "o1" });
  });

  it("only the owner or a team admin decides", async () => {
    await request();
    for (const role of ["developer", "member", "auditor", null]) {
      expect(canApproveRisk(role)).toBe(false);
      expect(await decide({ role, actorId: "other" })).toMatchObject({ ok: false, status: 403 });
    }
    expect(await decide({ role: "admin", actorId: "adm" })).toMatchObject({ ok: true });
  });

  it("a rejection reopens the exposure and keeps the request", async () => {
    await request();
    expect(await decide({ approve: false, note: "Patch it instead." })).toEqual({ ok: true, status: "open" });
    expect(exposure()).toMatchObject({ status: "open", accepted_until: null });
    expect(db.rows("threat_risk_acceptances")[0]).toMatchObject({ decision: "rejected", decision_note: "Patch it instead.", expires_at: null });
    expect(audits().at(-1)).toBe("threat_risk.rejected");
    // And it can be asked again.
    expect(await request()).toMatchObject({ ok: true });
  });

  it("refuses an end date in the past or over 90 days away", async () => {
    expect(await request({ until: plus(91) })).toMatchObject({ ok: false, status: 400, code: "acceptance_too_long" });
    expect(await request({ until: plus(-1) })).toMatchObject({ ok: false, status: 400 });
    expect(await request({ until: "soon" })).toMatchObject({ ok: false, status: 400 });
    expect(exposure().status).toBe("open");
    await request({ until: plus(1) });
    expect(await decide({ now: new Date(plus(2)) })).toMatchObject({ ok: false, status: 409, code: "acceptance_until_required" });
  });

  it("refuses moves the state machine doesn't have: asking twice, deciding nothing, a closed exposure", async () => {
    expect(await decide()).toMatchObject({ ok: false, status: 409, code: "invalid_transition" });
    await request();
    expect(await request()).toMatchObject({ ok: false, status: 409, code: "invalid_transition" });
    exposure().status = "verified_fixed";
    expect(await decide()).toMatchObject({ ok: false, status: 409 });
    expect(await request()).toMatchObject({ ok: false, status: 409 });
    expect(await request({ ownerId: "o2" })).toMatchObject({ ok: false, status: 404 });
    expect(await decide({ ownerId: "o2" })).toMatchObject({ ok: false, status: 404 });
  });

  it("a request left over when the exposure closed is set aside, not approved later", async () => {
    await request();
    exposure().status = "open"; // it closed as no longer seen, then reopened
    await request({ reason: "A second, different reason." });
    expect(db.rows("threat_risk_acceptances").map((r) => r.decision)).toEqual(["superseded", null]);
    await decide();
    expect(db.rows("threat_risk_acceptances").map((r) => r.decision)).toEqual(["superseded", "approved"]);
  });

  it("won't approve when it can't tell who asked", async () => {
    await request();
    db.rows("threat_risk_acceptances")[0].requester = null;
    expect(await decide()).toMatchObject({ ok: false, status: 409, code: "no_request" });
    expect(await decide({ approve: false })).toMatchObject({ ok: true, status: "open" });
  });

  it("puts everything back when the record can't be written", async () => {
    db.fail({ table: "threat_risk_acceptances", op: "insert", message: "boom", once: true });
    expect(await request()).toMatchObject({ ok: false, status: 500 });
    expect(exposure().status).toBe("open");
    await request();
    db.fail({ table: "threat_risk_acceptances", op: "update", message: "boom", once: true });
    expect(await decide()).toMatchObject({ ok: false, status: 500 });
    expect(exposure()).toMatchObject({ status: "risk_requested", accepted_until: null });
    expect(events()).toEqual(["risk_requested"]);
  });

  it("someone who loses the race can't clear the winner's request", async () => {
    // The winner's request lands after the loser read the exposure as open.
    db.rows("threat_risk_acceptances").push({ id: "r1", exposure_id: "e1", owner: "o1", requester: "other", reason: REASON, decision: null });
    const from = db.client.from.bind(db.client);
    vi.spyOn(db.client, "from").mockImplementation(((table: string) => {
      if (table === "threat_risk_acceptances") exposure().status = "risk_requested";
      return from(table);
    }) as never);
    expect(await request()).toMatchObject({ ok: false, status: 409 });
    expect(db.rows("threat_risk_acceptances")).toMatchObject([{ id: "r1", decision: null }]);
  });

  it("no accepted risk without a decided request", async () => {
    await request();
    // The request is superseded between reading it and deciding it.
    const from = db.client.from.bind(db.client);
    let reads = 0;
    vi.spyOn(db.client, "from").mockImplementation(((table: string) => {
      if (table === "threat_risk_acceptances" && ++reads === 2) db.rows(table)[0].decision = "superseded";
      return from(table);
    }) as never);
    expect(await decide()).toMatchObject({ ok: false, status: 409 });
    expect(exposure()).toMatchObject({ status: "risk_requested", accepted_until: null });
    expect(events()).toEqual(["risk_requested"]);
  });

  it("says it isn't ready before migration 097", async () => {
    db.fail({ table: "threat_risk_acceptances", op: "*", message: "no table", code: "42P01" });
    expect(await request()).toMatchObject({ ok: false, status: 503 });
    expect(exposure().status).toBe("open");
  });
});

describe("expiry", () => {
  it("reopens a risk whose time is up, and leaves the rest", async () => {
    await request({ until: plus(5) });
    await decide();
    expect(await expireAcceptances(db.client, NOW)).toEqual({ expired: 0, errors: [] });
    expect(await expireAcceptances(db.client, new Date(plus(5)))).toEqual({ expired: 1, errors: [] });
    expect(exposure()).toMatchObject({ status: "open", accepted_until: null });
    expect(db.rows("threat_risk_acceptances")[0].expired_at).toBe(plus(5));
    expect(events().at(-1)).toBe("acceptance_expired");
    expect(db.rows("audit_logs").at(-1)).toMatchObject({ action: "threat_risk.expired", owner: "o1", actor: null });
    expect(await expireAcceptances(db.client, new Date(plus(6)))).toEqual({ expired: 0, errors: [] });
  });

  it("reports a failure, and is quiet before the tables exist", async () => {
    db.fail({ table: "threat_exposures", op: "select", message: "boom", once: true });
    expect((await expireAcceptances(db.client, NOW)).errors[0]).toContain("boom");
    db.fail({ table: "threat_exposures", op: "select", message: "none", code: "42P01", once: true });
    expect(await expireAcceptances(db.client, NOW)).toEqual({ expired: 0, errors: [] });
  });
});

describe("not affected statements (phase 7b)", () => {
  const DETAIL = "We build without the vulnerable module; checked the build config.";
  const ask = (over = {}) => requestNotAffected(db.client, { ownerId: "o1", actorId: "admin1", role: "admin", exposureId: "e1", justification: "vulnerable_code_not_present", detail: DETAIL, now: NOW, ...over });

  it("the owner or an admin asks, someone else approves, and the statement goes on the exposure", async () => {
    expect(await ask()).toEqual({ ok: true, status: "risk_requested" });
    expect(db.rows("threat_risk_acceptances")[0]).toMatchObject({ kind: "not_affected", vex_justification: "vulnerable_code_not_present", vex_detail: DETAIL, requester: "admin1" });
    expect(await decide()).toEqual({ ok: true, status: "not_affected" });
    expect(exposure()).toMatchObject({ status: "not_affected", accepted_until: null, vex_justification: "vulnerable_code_not_present", vex_detail: DETAIL });
    expect(db.rows("threat_risk_acceptances")[0]).toMatchObject({ decision: "approved", approver: "o1", expires_at: null, self_approved: false });
    expect(events()).toEqual(["not_affected_requested", "not_affected_approved"]);
    expect(audits()).toEqual(["threat_risk.not_affected_requested", "threat_risk.not_affected_approved"]);
  });

  it("a developer or viewer can't ask, and a bad reason is refused", async () => {
    expect(await ask({ role: "developer" })).toMatchObject({ ok: false, status: 403 });
    expect(await ask({ role: "viewer" })).toMatchObject({ ok: false, status: 403 });
    expect(await ask({ detail: "short" })).toMatchObject({ ok: false, status: 400 });
    expect(await ask({ justification: "trust_me" })).toMatchObject({ ok: false, status: 400 });
    expect(exposure().status).toBe("open");
  });

  it("whoever asked can't approve it while someone else on the account could", async () => {
    await ask({ actorId: "o1", role: "owner" });
    expect(await decide({ soleUser: true, confirmation: SELF_APPROVE_PHRASE })).toMatchObject({ ok: false, status: 409, code: "same_person" });
    expect(await decide({ noOtherApprover: false })).toMatchObject({ ok: false, status: 409, code: "same_person" });
    expect(exposure().status).toBe("risk_requested");
  });

  it("alone on the account, the owner approves their own, and it says self-approved everywhere", async () => {
    await ask({ actorId: "o1", role: "owner" });
    expect(await decide({ noOtherApprover: true })).toEqual({ ok: true, status: "not_affected" });
    expect(db.rows("threat_risk_acceptances")[0]).toMatchObject({ decision: "approved", approver: "o1", requester: "o1", self_approved: true });
    // The VEX export carries the exposure's detail, so the note goes there.
    expect(exposure().vex_detail).toBe(`${DETAIL} ${SELF_APPROVED_VEX_NOTE}`);
    const audit = db.rows("audit_logs").at(-1)!;
    expect(audit).toMatchObject({ action: "threat_risk.not_affected_approved", metadata: { self_approved: true, requester: "o1" } });
    expect(db.rows("threat_exposure_events").at(-1)!.detail).toMatchObject({ self_approved: true });
  });

  it("someone else's approval is recorded as not self-approved, and the detail is left as written", async () => {
    await ask();
    await decide({ noOtherApprover: true });
    expect(db.rows("audit_logs").at(-1)!.metadata).toMatchObject({ self_approved: false });
    expect(exposure().vex_detail).toBe(DETAIL);
  });

  it("nobody else could approve when the rest of the team are developers or viewers", () => {
    const owner = { id: "o1", role: "owner" };
    expect(noOtherApprover([owner], "o1")).toBe(true);
    expect(noOtherApprover([owner, { id: "d1", role: "developer" }, { id: "v1", role: "viewer" }], "o1")).toBe(true);
    expect(noOtherApprover([owner, { id: "a1", role: "admin" }], "o1")).toBe(false);
    expect(noOtherApprover([owner, { id: "a1", role: "admin" }], "a1")).toBe(false);
  });

  it("a refusal reopens it", async () => {
    await ask();
    expect(await decide({ approve: false })).toEqual({ ok: true, status: "open" });
    expect(audits().at(-1)).toBe("threat_risk.not_affected_rejected");
  });

  it("never expires like an accepted risk, and is ended when new evidence reopens it", async () => {
    await ask();
    await decide();
    expect(await expireAcceptances(db.client, new Date(plus(400)))).toEqual({ expired: 0, errors: [] });
    expect(exposure().status).toBe("not_affected");
    await withdrawStatement(db.client, "o1", "e1", plus(2));
    expect(db.rows("threat_risk_acceptances")[0].expired_at).toBe(plus(2));
    expect(audits().at(-1)).toBe("threat_risk.not_affected_reopened");
  });

  it("the schema takes a justification from the list and a real explanation", () => {
    expect(riskActionSchema.safeParse({ action: "request_not_affected", justification: "component_not_present", detail: DETAIL }).success).toBe(true);
    expect(riskActionSchema.safeParse({ action: "request_not_affected", justification: "code_not_present", detail: DETAIL }).success).toBe(false);
    expect(riskActionSchema.safeParse({ action: "request_not_affected", justification: "component_not_present", detail: "short" }).success).toBe(false);
  });
});

describe("riskActionSchema", () => {
  it("wants a real reason and an end date", () => {
    expect(riskActionSchema.safeParse({ action: "request", reason: "short", until: plus(1) }).success).toBe(false);
    expect(riskActionSchema.safeParse({ action: "request", reason: REASON }).success).toBe(false);
    expect(riskActionSchema.safeParse({ action: "request", reason: REASON, until: plus(1) }).success).toBe(true);
    expect(riskActionSchema.safeParse({ action: "approve", until: plus(900) }).success).toBe(false);
  });
});
