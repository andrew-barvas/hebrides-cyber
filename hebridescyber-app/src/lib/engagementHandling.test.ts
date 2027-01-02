// @vitest-environment node
import type { SupabaseClient } from "@supabase/supabase-js";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fakeDb } from "@/__tests__/helpers/fakeDb";
import { fakeBucket, jpeg } from "@/__tests__/helpers/screenshots";
import { addScreenshot, readJpeg } from "./engagementScreenshots";
import { addSecret, applyEngagementRetention, deleteEvidence, endedAt, eraseSecretsAtEnd, evidenceDeleteDate, openSecret, secondApproverRequired } from "./engagementHandling";

const now = new Date("2026-12-23T00:00:00Z");
const e = (over: object = {}) => ({ id: "e1", owner: "o1", state: "in_window" as const, closed_at: null, aborted_at: null, expires_at: "2027-01-10T00:00:00Z", evidence_retention_days: 30, ...over });
const client = (db: ReturnType<typeof fakeDb>) => db as unknown as SupabaseClient;

beforeEach(() => {
  vi.stubEnv("CREDENTIALS_ENC_KEY", Buffer.alloc(32, 7).toString("base64"));
  vi.spyOn(console, "error").mockImplementation(() => undefined);
});

const secret = (engagementId = "e1") => ({ engagementId, owner: "o1", callerId: "o1", kind: "for_testing" as const, host: "a.example", label: "Standard user", username: "tester", secret: "Winter2026!" });

describe("secrets", () => {
  it("are stored sealed, and open only for the right engagement and kind", async () => {
    const db = fakeDb();
    const saved = await addSecret(client(db), secret());
    if (!saved.ok) throw new Error("expected a saved secret");
    expect(JSON.stringify(db.tables)).not.toMatch(/Winter2026|tester/);
    expect(await openSecret(client(db), "e1", saved.data, ["for_testing"], async () => true)).toEqual({ ok: true, data: { username: "tester", secret: "Winter2026!" } });
    expect(await openSecret(client(db), "e1", saved.data, ["found"], async () => true)).toEqual({ ok: true, data: null });
    expect(await openSecret(client(db), "e2", saved.data, ["for_testing"], async () => true)).toEqual({ ok: true, data: null });
  });

  it("say nothing about the value when the key has changed", async () => {
    const db = fakeDb();
    const saved = await addSecret(client(db), secret());
    vi.stubEnv("CREDENTIALS_ENC_KEY", Buffer.alloc(32, 9).toString("base64"));
    const opened = await openSecret(client(db), "e1", saved.ok ? saved.data : "", ["for_testing"], async () => true);
    expect(opened).toMatchObject({ ok: false });
    expect(JSON.stringify(opened)).not.toMatch(/enc:v1|Winter/);
  });

  it("are erased at the end without ever blocking it", async () => {
    const db = fakeDb();
    await addSecret(client(db), secret());
    await addSecret(client(db), secret("e2"));
    await eraseSecretsAtEnd(client(db), e(), "admin-1");
    expect(db.tables.engagement_secrets.map((s) => [s.engagement_id, s.secret_sealed === null, s.username_sealed === null])).toEqual([["e1", true, true], ["e2", false, false]]);
    expect(db.tables.audit_logs).toMatchObject([{ action: "engagement_secret.erased_at_end", metadata: { erased: 1 } }]);
    db.failing.engagement_secrets = { message: "down" };
    await expect(eraseSecretsAtEnd(client(db), e(), null)).resolves.toBeUndefined();
    await expect(eraseSecretsAtEnd({} as SupabaseClient, e(), null)).resolves.toBeUndefined();
  });
});

describe("when an engagement has ended", () => {
  it("is closed, stopped or expired", () => {
    expect(endedAt(e(), now)).toBeNull();
    expect(endedAt(e({ expires_at: null }), now)).toBeNull();
    expect(endedAt(e({ expires_at: "2026-12-20T00:00:00Z" }), now)).toBe("2026-12-20T00:00:00Z");
    expect(endedAt(e({ state: "closed", closed_at: "2026-12-01T00:00:00Z" }), now)).toBe("2026-12-01T00:00:00Z");
    expect(endedAt(e({ state: "aborted", aborted_at: "2026-12-02T00:00:00Z" }), now)).toBe("2026-12-02T00:00:00Z");
    // Closing one that had already expired doesn't put the date back.
    expect(endedAt(e({ state: "closed", closed_at: "2026-12-20T00:00:00Z", expires_at: "2026-11-01T00:00:00Z" }), now)).toBe("2026-11-01T00:00:00Z");
    expect(endedAt(e({ state: "closed", expires_at: null }), now)).toBe(now.toISOString());
    expect(evidenceDeleteDate(e({ state: "closed", closed_at: "2026-12-01T00:00:00Z" }), 30, now)).toBe("2026-12-31T00:00:00.000Z");
    expect(evidenceDeleteDate(e(), 30, now)).toBeNull();
  });
});

describe("the daily job", () => {
  const seeded = async (engagement: object) => {
    const db = fakeDb({
      engagements: [e(engagement)],
      engagement_reports: [{ id: "r1", engagement_id: "e1" }],
      engagement_report_versions: [{ id: "v1", report_id: "r1", engagement_id: "e1", version: 1, content: "{}", sha256: "abc", content_deleted_at: null }],
      engagement_report_items: [{ id: "i1", report_id: "r1", title: "Keep", evidence: "screen", analyst_note: "ours", remediation: "Fix it" }, { id: "i9", report_id: "r9", evidence: "someone else's" }],
      engagement_findings: [{ id: "f1", engagement_id: "e1", title: "Keep", evidence: "screen", withdrawn_reason: null, rule_out_note: "" }, { id: "f2", engagement_id: "e1", evidence: "", withdrawn_reason: "Wrong server", rule_out_reason: "false_alarm", rule_out_note: "Checked the banner" }],
      engagement_activity: [{ id: "a1", engagement_id: "e1", source_ip: "192.0.2.1", description: "Keep", response_note: "Our alert" }],
      engagement_retests: [{ id: "t1", engagement_id: "e1", status: "done", authorised_until: "2026-12-01T00:00:00Z", answered_at: "2026-11-20T00:00:00Z", customer_note: "Patched", answer: "Done" }],
      engagement_messages: [{ id: "m1", engagement_id: "e1", body: "private" }, { id: "m9", engagement_id: "e9", body: "someone else's" }],
      engagement_retest_items: [{ retest_id: "t1", item_id: "i1", note: "seen", result: "fixed" }],
    });
    await addSecret(client(db), secret());
    return db;
  };

  it("deletes the screenshots too, and leaves everything else deleted when only their storage is down", async () => {
    const db = await seeded({ expires_at: "2026-12-20T00:00:00Z" });
    const picture = readJpeg(jpeg());
    if (!picture.ok) throw new Error(picture.error);
    const files = fakeBucket();
    const admin = { from: db.from, storage: files.storage } as unknown as SupabaseClient;
    await addScreenshot(admin, { engagementId: "e1", findingId: "f1", owner: "o1", callerId: "a1", caption: "The order page", picture: picture.picture });
    Object.assign(db.tables.engagement_screenshots[0], { deleted_at: null });
    files.failing = "storage down";
    const due = new Date("2027-01-20T00:00:00Z");
    expect((await applyEngagementRetention(admin, due)).errors).toEqual([expect.stringContaining("storage down")]);
    expect(db.tables.engagement_findings[0].evidence).toBe("");
    expect(files.objects.size).toBe(1);
    files.failing = null;
    expect(await applyEngagementRetention(admin, due)).toMatchObject({ evidenceDeleted: 1, errors: [] });
    expect(files.objects.size).toBe(0);
    expect(db.tables.engagement_screenshots[0]).toMatchObject({ key_sealed: null, caption: "", sha256: picture.picture.sha256 });
  });

  it("leaves an engagement under way alone", async () => {
    const db = await seeded({});
    expect(await applyEngagementRetention(client(db), now)).toEqual({ secretsErased: 0, evidenceDeleted: 0, errors: [] });
  });

  it("erases secrets at once, and evidence only on its date", async () => {
    const db = await seeded({ expires_at: "2026-12-20T00:00:00Z" });
    expect(await applyEngagementRetention(client(db), now)).toEqual({ secretsErased: 1, evidenceDeleted: 0, errors: [] });
    expect(await applyEngagementRetention(client(db), new Date("2027-01-20T00:00:00Z"))).toEqual({ secretsErased: 0, evidenceDeleted: 12, errors: [] });
    expect(db.tables.engagement_messages.map((m) => m.id)).toEqual(["m9"]);
    expect(db.tables.engagement_report_items).toMatchObject([{ title: "Keep", evidence: "", remediation: "Fix it" }, { evidence: "someone else's" }]);
    // The fingerprints stay, so a copy someone kept can still be checked.
    expect(db.tables.engagement_report_versions[0]).toMatchObject({ content: null, sha256: "abc", content_deleted_at: "2027-01-20T00:00:00.000Z" });
    expect(db.tables.engagement_findings[0]).toMatchObject({ evidence: "", evidence_deleted_at: "2027-01-20T00:00:00.000Z" });
    expect(db.tables.engagement_retest_items[0]).toMatchObject({ note: "", result: "fixed" });
    expect(db.tables.engagement_activity[0]).toMatchObject({ source_ip: null, description: "Keep", response_note: "" });
    expect(db.tables.engagement_findings[1].withdrawn_reason).toBeNull();
    // Why it was ruled out stays; how we checked may quote what we saw.
    expect(db.tables.engagement_findings[1]).toMatchObject({ rule_out_reason: "false_alarm", rule_out_note: "" });
    expect(db.tables.engagement_report_items[0].analyst_note).toBe("");
    expect(db.tables.engagement_retests[0]).toMatchObject({ customer_note: "", answer: "", status: "done" });
    expect(db.tables.engagements[0].evidence_deleted_at).toBe("2027-01-20T00:00:00.000Z");
    expect(db.tables.audit_logs.map((a) => a.action)).toEqual(["engagement_secret.erased_at_end", "engagement_evidence.deleted"]);
    // Nothing left: a second run changes and records nothing.
    expect(await applyEngagementRetention(client(db), new Date("2027-01-21T00:00:00Z"))).toMatchObject({ evidenceDeleted: 0 });
    expect(db.tables.audit_logs).toHaveLength(2);
  });

  it("deletes the checklist's notes too, keeping each test's result and why it wasn't done", async () => {
    const db = await seeded({ state: "closed", closed_at: "2026-10-01T00:00:00Z" });
    db.tables.engagement_checklist = [{ engagement_id: "e1", test_id: "WSTG-ERRH-01", status: "not_tested", reason: "Offline", note: "private" }, { engagement_id: "e9", test_id: "WSTG-ERRH-01", note: "someone else's" }];
    expect((await applyEngagementRetention(client(db), now)).evidenceDeleted).toBe(13);
    expect(db.tables.engagement_checklist).toMatchObject([{ status: "not_tested", reason: "Offline", note: "" }, { note: "someone else's" }]);
    db.failing.engagement_checklist = { message: "down" };
    expect(await deleteEvidence(client(db), "e1")).toMatchObject({ ok: false });
    db.failing.engagement_checklist = { code: "42P01", message: "missing" };
    expect(await deleteEvidence(client(db), "e1")).toMatchObject({ ok: true });
  });

  it("waits for a retest under way, and keeps what a recent one said", async () => {
    const db = await seeded({ state: "closed", closed_at: "2026-10-01T00:00:00Z" });
    const [retest] = db.tables.engagement_retests;
    Object.assign(retest, { status: "requested", authorised_until: "2027-01-10T00:00:00Z", answered_at: null });
    expect((await applyEngagementRetention(client(db), now)).evidenceDeleted).toBe(0);
    Object.assign(retest, { status: "done", answered_at: "2026-12-20T00:00:00Z" });
    await applyEngagementRetention(client(db), now);
    expect(db.tables.engagement_findings[0].evidence).toBe("");
    expect([db.tables.engagement_retest_items[0].note, retest.answer]).toEqual(["seen", "Done"]);
    await applyEngagementRetention(client(db), new Date("2027-01-20T00:00:00Z"));
    expect([db.tables.engagement_retest_items[0].note, retest.answer]).toEqual(["", ""]);
  });

  it("doesn't wait for a retest whose permission has run out", async () => {
    const db = await seeded({ state: "closed", closed_at: "2026-10-01T00:00:00Z" });
    Object.assign(db.tables.engagement_retests[0], { status: "requested", answered_at: null });
    expect((await applyEngagementRetention(client(db), now)).evidenceDeleted).toBe(12);
  });

  it("reports what it couldn't do, and never claims it was done", async () => {
    const db = await seeded({ state: "closed", closed_at: "2026-10-01T00:00:00Z" });
    db.failing.engagement_secrets = { message: "s" };
    db.failing.engagement_findings = { message: "f" };
    const run = await applyEngagementRetention(client(db), now);
    expect(run.errors).toEqual(["secrets of e1: s", "evidence of e1: f"]);
    expect(db.tables.engagements[0].evidence_deleted_at).toBeUndefined();
    db.failing = { engagements: { message: "down" } };
    expect((await applyEngagementRetention(client(db), now)).errors).toHaveLength(1);
    for (const table of ["engagement_reports", "engagement_retests"]) {
      db.failing = { [table]: { message: "down" } };
      expect(await deleteEvidence(client(db), "e1")).toMatchObject({ ok: false });
    }
  });
});

it("asks for a second approver only when switched on", () => {
  expect(secondApproverRequired({})).toBe(false);
  expect(secondApproverRequired({ EXPLOIT_SECOND_APPROVER: "true" })).toBe(true);
});
