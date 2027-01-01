import { beforeEach, describe, expect, it, vi } from "vitest";

const { sendEmail, recordNotice } = vi.hoisted(() => ({ sendEmail: vi.fn(), recordNotice: vi.fn() }));
vi.mock("./email", async (original) => ({ ...(await original<typeof import("./email")>()), sendEmail }));
vi.mock("./notices", () => ({ recordNotice }));
import { sendAccessReviewReminders } from "./accessReview";
import { memoryDb } from "./threatWatch/testDb";

const now = new Date("2027-03-15T08:00:00Z");
const team = (id: string, over: Record<string, unknown> = {}) => ({ id, owner_id: `o-${id}`, name: "Harbour", access_review_due_on: "2027-03-14", access_review_reminded_at: null, ...over });
const database = (teams: Array<Record<string, unknown>>) =>
  memoryDb({ teams, team_members: teams.filter((t) => t.id !== "empty").map((t) => ({ team_id: t.id, user_id: "m1" })), users: teams.map((t) => ({ id: t.owner_id, email: `${t.id}@example.test` })) });

beforeEach(() => {
  sendEmail.mockReset().mockResolvedValue({ ok: true });
  recordNotice.mockReset();
});

describe("reminders that an access review is due", () => {
  it("tells the owner once, and not those with nothing due or nobody to review", async () => {
    const db = database([team("a"), team("later", { access_review_due_on: "2027-03-16" }), team("off", { access_review_due_on: null }), team("told", { access_review_reminded_at: "2027-03-14T08:00:00Z" }), team("empty")]);
    expect(await sendAccessReviewReminders(db.client, { now })).toEqual({ due: 1, sent: 1, errors: [] });
    expect(sendEmail).toHaveBeenCalledTimes(1);
    expect(sendEmail).toHaveBeenCalledWith(expect.objectContaining({ to: "a@example.test", subject: "Time to review who has access to your account" }));
    expect(recordNotice).toHaveBeenCalledWith(db.client, { owner: "o-a", kind: "access-review", title: "Time to review who has access to your account", path: "/account" });
    expect(await sendAccessReviewReminders(db.client, { now })).toEqual({ due: 0, sent: 0, errors: [] });
  });

  it("tries again tomorrow when the email doesn't go, naming nobody", async () => {
    sendEmail.mockResolvedValue({ ok: false, error: "refused a@example.test" });
    const db = database([team("a")]);
    const out = await sendAccessReviewReminders(db.client, { now });
    expect(out).toMatchObject({ due: 1, sent: 0 });
    expect(out.errors).toHaveLength(1);
    expect(out.errors.join()).not.toContain("example.test");
    expect(db.tables.teams[0].access_review_reminded_at).toBeNull();
    expect(recordNotice).not.toHaveBeenCalled();
  });

  it("does nothing before the migration, and fails loudly when it can't read", async () => {
    const db = database([team("a")]);
    db.fail({ table: "teams", op: "select", message: "no such column", code: "42703", once: true });
    expect(await sendAccessReviewReminders(db.client, { now })).toEqual({ due: 0, sent: 0, errors: [] });
    db.fail({ table: "teams", op: "select", message: "timeout" });
    await expect(sendAccessReviewReminders(db.client, { now })).rejects.toThrow(/could not read the teams/i);
  });
});
