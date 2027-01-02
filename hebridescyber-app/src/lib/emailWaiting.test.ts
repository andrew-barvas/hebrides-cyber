import { beforeEach, describe, expect, it, vi } from "vitest";

const { sendEmail } = vi.hoisted(() => ({ sendEmail: vi.fn() }));
vi.mock("./email", async (orig) => ({ ...(await orig<typeof import("./email")>()), sendEmail }));

import { deleteExpiredEmails, sendEmailOrKeep, sendWaitingEmails } from "./emailWaiting";
import { memoryDb } from "./threatWatch/testDb";

const NOW = new Date("2027-01-02T10:00:00Z");
const MAIL = { subject: "New critical finding on shop.example", html: "<p>Look</p>" };
const row = (o: Record<string, unknown> = {}) => ({ id: "w1", owner: "me", person: "me", topic: "t1", ...MAIL, attempts: 1, version: "v1", created_at: "2027-01-02T09:00:00Z", expires_at: "2027-01-05T09:00:00Z", ...o });
const people = { users: [{ id: "me", email: "me@shop.example" }, { id: "col", email: "col@shop.example" }], teams: [{ id: "t", owner_id: "me" }], team_members: [{ team_id: "t", user_id: "col", role: "member" }] };
const setup = (waiting: Record<string, unknown>[] = []) => memoryDb({ ...people, email_waiting: waiting });

beforeEach(() => {
  sendEmail.mockReset().mockResolvedValue({ ok: true });
  vi.spyOn(console, "error").mockImplementation(() => {});
});

describe("sendEmailOrKeep", () => {
  const to = { owner: "me", person: "me", email: "me@shop.example" };

  it("sends, and keeps nothing when it is accepted", async () => {
    const db = setup();
    expect(await sendEmailOrKeep(db.client, to, MAIL)).toEqual({ ok: true });
    expect(sendEmail).toHaveBeenCalledExactlyOnceWith({ to: "me@shop.example", ...MAIL });
    expect(db.rows("email_waiting")).toEqual([]);
  });

  it("keeps one that isn't accepted, for 3 days, without the address", async () => {
    sendEmail.mockResolvedValue({ ok: false, error: "Resend responded 503" });
    const db = setup();
    expect(await sendEmailOrKeep(db.client, to, MAIL)).toEqual({ ok: false, error: "Resend responded 503" });
    const [kept] = db.rows("email_waiting");
    expect(kept).toMatchObject({ owner: "me", person: "me", ...MAIL, attempts: 1 });
    expect(Date.parse(kept.expires_at as string) - Date.parse(kept.created_at as string)).toBe(3 * 86_400_000);
    expect(JSON.stringify(kept)).not.toContain("me@shop.example");
  });

  it("replaces an older one on the same topic", async () => {
    sendEmail.mockResolvedValue({ ok: false });
    const db = setup();
    await sendEmailOrKeep(db.client, to, { ...MAIL, subject: "old" }, "scan:shop.example");
    await sendEmailOrKeep(db.client, to, { ...MAIL, subject: "new" }, "scan:shop.example");
    expect(db.rows("email_waiting").map((r) => r.subject)).toEqual(["new"]);
  });

  it("forgets an older one on the topic once a newer one is sent", async () => {
    const db = setup([row({ topic: "scan:shop.example" })]);
    await sendEmailOrKeep(db.client, to, MAIL, "scan:shop.example");
    expect(db.rows("email_waiting")).toEqual([]);
  });

  it.each([{ ok: false, error: "Resend responded 422", refused: true }, { ok: false, error: "RESEND_API_KEY not configured", unconfigured: true }])("doesn't keep one that could never be sent (%o)", async (answer) => {
    sendEmail.mockResolvedValue(answer);
    const db = setup();
    await sendEmailOrKeep(db.client, to, MAIL);
    expect(db.rows("email_waiting")).toEqual([]);
  });

  it("never throws, whatever the database does", async () => {
    sendEmail.mockRejectedValue(new Error("down"));
    const db = setup();
    db.fail({ table: "email_waiting", op: "upsert", message: "no" });
    expect(await sendEmailOrKeep(db.client, to, MAIL)).toMatchObject({ ok: false });
  });
});

describe("sendWaitingEmails", () => {
  it("sends it to the address as it is now, saying it is late, and forgets it", async () => {
    const db = setup([row()]);
    db.rows("users")[0].email = "new@shop.example";
    expect(await sendWaitingEmails(db.client, NOW)).toEqual({ sent: 1, waiting: 0, dropped: 0, errors: [] });
    const [mail] = sendEmail.mock.calls[0];
    expect(mail).toMatchObject({ to: "new@shop.example", subject: MAIL.subject, idempotencyKey: "waiting-v1" });
    expect(mail.html).toContain("first tried on 2 January at 09:00 (UK time)");
    expect(mail.html).toContain("<p>Look</p>");
    expect(db.rows("email_waiting")).toEqual([]);
  });

  it("stops at the first refusal that isn't about the email itself, and keeps them all", async () => {
    sendEmail.mockResolvedValue({ ok: false, error: "Resend responded 429" });
    const db = setup([row(), row({ id: "w2", topic: "t2", version: "v2" })]);
    expect(await sendWaitingEmails(db.client, NOW)).toMatchObject({ sent: 0, waiting: 2 });
    expect(sendEmail).toHaveBeenCalledTimes(1);
    expect(db.rows("email_waiting").map((r) => r.attempts).sort()).toEqual([1, 2]);
  });

  it("drops one the service says it will never take, and carries on", async () => {
    sendEmail.mockResolvedValueOnce({ ok: false, error: "Resend responded 422", refused: true });
    const db = setup([row(), row({ id: "w2", topic: "t2", version: "v2", created_at: "2027-01-02T09:30:00Z" })]);
    expect(await sendWaitingEmails(db.client, NOW)).toMatchObject({ sent: 1, dropped: 1, waiting: 0 });
    expect(db.rows("email_waiting")).toEqual([]);
  });

  it("sends a colleague theirs only while they are on the team", async () => {
    const db = setup([row({ person: "col" })]);
    await sendWaitingEmails(db.client, NOW);
    expect(sendEmail.mock.calls[0][0].to).toBe("col@shop.example");

    sendEmail.mockClear();
    const left = setup([row({ person: "col" })]);
    left.rows("team_members").length = 0;
    expect(await sendWaitingEmails(left.client, NOW)).toMatchObject({ sent: 0, dropped: 1 });
    expect(sendEmail).not.toHaveBeenCalled();
  });

  it("keeps it when the team or address can't be read", async () => {
    const db = setup([row()]);
    db.fail({ table: "users", op: "select", message: "db down" });
    const got = await sendWaitingEmails(db.client, NOW);
    expect(got.errors).toHaveLength(1);
    expect(sendEmail).not.toHaveBeenCalled();
    expect(db.rows("email_waiting")).toHaveLength(1);
  });

  it("leaves expired ones to the clean-up", async () => {
    const db = setup([row({ expires_at: "2027-01-02T09:59:00Z" })]);
    await sendWaitingEmails(db.client, NOW);
    expect(sendEmail).not.toHaveBeenCalled();
    expect(await deleteExpiredEmails(db.client, NOW)).toMatchObject({ error: null });
    expect(db.rows("email_waiting")).toEqual([]);
  });

  it("says nothing before the table exists", async () => {
    const db = setup();
    db.fail({ table: "email_waiting", op: "select", message: "missing", code: "42P01" });
    expect((await sendWaitingEmails(db.client, NOW)).errors).toEqual([]);
  });
});
