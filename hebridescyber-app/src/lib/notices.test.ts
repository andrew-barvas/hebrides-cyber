// @vitest-environment node
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { deleteOldNotices, listNotices, markRead, NOTICE_PAGE, recordNotice, sitePath, unreadNotices } from "./notices";
import { memoryDb, type MemoryDb } from "./threatWatch/testDb";

const ME = "me";
const BOSS = "boss";
const OTHER = "other";
const at = (minute: number) => new Date(Date.UTC(2026, 11, 20, 0, minute)).toISOString();
const row = (id: string, over: object = {}) => ({ id, person: ME, owner: ME, kind: "site-down", title: `Notice ${id}`, path: "/dashboard", created_at: at(1), read_at: null, ...over });
const team = { teams: [{ id: "t", owner_id: BOSS, two_step_required_from: null }], users: [{ id: BOSS, email: "boss@example.test" }] };
let db: MemoryDb;
let log: ReturnType<typeof vi.spyOn>;

beforeEach(() => {
  log = vi.spyOn(console, "error").mockImplementation(() => {});
});
afterEach(() => {
  log.mockRestore();
});

describe("recordNotice", () => {
  const notice = { owner: ME, kind: "site-down", title: "shop.example is down", path: "/dashboard/integrations" } as const;

  it("saves one for the owner, unless it is for someone else", async () => {
    db = memoryDb();
    await recordNotice(db.client, notice);
    await recordNotice(db.client, { ...notice, people: ["a", "b", "a"] });
    expect(db.rows("notices").map((n) => [n.person, n.owner])).toEqual([[ME, ME], ["a", ME], ["b", ME]]);
  });

  it("saves nothing when there is nobody to tell", async () => {
    db = memoryDb();
    await recordNotice(db.client, { ...notice, people: [] });
    expect(db.rows("notices")).toEqual([]);
  });

  it("keeps the title to one line that fits", async () => {
    db = memoryDb();
    await recordNotice(db.client, { ...notice, title: `Two\n lines ${"x".repeat(300)}` });
    const title = db.rows("notices")[0].title as string;
    expect(title).toHaveLength(200);
    expect(title).toMatch(/^Two lines x+…$/);
  });

  it("never throws, so the alert still goes", async () => {
    db = memoryDb();
    db.fail({ table: "notices", op: "insert", message: "down for shop.example", once: true });
    await expect(recordNotice(db.client, notice)).resolves.toBeUndefined();
    expect(log).toHaveBeenCalledOnce();
    await expect(recordNotice({} as never, notice)).resolves.toBeUndefined();
  });

  it("is quiet before the migration is applied", async () => {
    db = memoryDb();
    db.fail({ table: "notices", op: "insert", message: 'relation "notices" does not exist', code: "42P01" });
    await recordNotice(db.client, notice);
    expect(log).not.toHaveBeenCalled();
  });
});

it("keeps only the page from a link", () => {
  expect(sitePath("https://staging.example.test/dashboard/assets?tab=1#top")).toBe("/dashboard/assets?tab=1#top");
});

describe("listNotices", () => {
  it("gives the person's own, newest first, and how many are unread", async () => {
    db = memoryDb({ notices: [row("old", { read_at: at(5) }), row("new", { created_at: at(9) }), row("theirs", { person: OTHER, owner: OTHER })], team_members: [] });
    const { notices, unread, more } = await listNotices(db.client, ME);
    expect(notices.map((n) => [n.id, n.read, n.account])).toEqual([["new", false, null], ["old", true, null]]);
    expect({ unread, more }).toEqual({ unread: 1, more: false });
  });

  it("shows a team's only while the person is on it", async () => {
    const notices = [row("team", { owner: BOSS })];
    const on = memoryDb({ ...team, notices, team_members: [{ team_id: "t", user_id: ME, role: "developer" }] });
    expect((await listNotices(on.client, ME)).notices[0]).toMatchObject({ id: "team", account: "boss@example.test" });
    expect(await unreadNotices(on.client, ME)).toBe(1);
    const left = memoryDb({ ...team, notices, team_members: [] });
    expect(await listNotices(left.client, ME)).toMatchObject({ notices: [], unread: 0 });
    expect(await unreadNotices(left.client, ME)).toBe(0);
  });

  it("filters, and gives older ones a page at a time", async () => {
    db = memoryDb({ notices: Array.from({ length: NOTICE_PAGE + 5 }, (_, i) => row(`n${i}`, { created_at: at(i), kind: i === 2 ? "billing" : "site-down", read_at: i === 3 ? at(99) : null })), team_members: [] });
    const first = await listNotices(db.client, ME);
    expect(first.notices).toHaveLength(NOTICE_PAGE);
    expect(first.more).toBe(true);
    const next = await listNotices(db.client, ME, { before: first.notices.at(-1)!.created_at });
    expect(next.notices.map((n) => n.id)).toEqual(["n4", "n3", "n2", "n1", "n0"]);
    expect(next.more).toBe(false);
    expect((await listNotices(db.client, ME, { before: at(5), unread: true })).notices.map((n) => n.id)).not.toContain("n3");
    expect((await listNotices(db.client, ME, { kinds: ["billing"] })).notices.map((n) => n.id)).toEqual(["n2"]);
  });

  it.each([["notices", "could not"], ["team_members", "could not read the teams"]])("throws when %s can't be read, never an empty list", async (table, message) => {
    db = memoryDb({ notices: [], team_members: [] });
    db.fail({ table, op: "select", message: "down" });
    await expect(listNotices(db.client, ME)).rejects.toThrow(message);
    await expect(unreadNotices(db.client, ME)).rejects.toThrow(message);
  });
});

describe("markRead", () => {
  it("marks only the person's own, by id or up to a moment", async () => {
    db = memoryDb({ notices: [row("a"), row("b", { created_at: at(5) }), row("c", { created_at: at(9) }), row("theirs", { person: OTHER })] });
    await markRead(db.client, ME, { ids: ["a", "theirs"] }, new Date(at(20)));
    await markRead(db.client, ME, { upTo: at(5) }, new Date(at(30)));
    expect(db.rows("notices").map((n) => [n.id, n.read_at])).toEqual([["a", at(20)], ["b", at(30)], ["c", null], ["theirs", null]]);
  });

  it("throws when it can't be saved", async () => {
    db = memoryDb({ notices: [row("a")] });
    db.fail({ table: "notices", op: "update", message: "down" });
    await expect(markRead(db.client, ME, { ids: ["a"] })).rejects.toThrow("could not mark");
  });
});

describe("deleteOldNotices", () => {
  const now = new Date("2026-12-31T00:00:00Z");

  it("deletes those over 90 days old, read or not", async () => {
    db = memoryDb({ notices: [row("old", { created_at: "2026-10-01T00:00:00Z" }), row("new", { created_at: "2026-10-03T00:00:00Z", read_at: at(1) })] });
    expect((await deleteOldNotices(db.client, now)).error).toBeNull();
    expect(db.rows("notices").map((n) => n.id)).toEqual(["new"]);
  });

  it("says when it couldn't, except before the migration", async () => {
    db = memoryDb({ notices: [] });
    db.fail({ table: "notices", op: "delete", message: "down", once: true });
    expect(await deleteOldNotices(db.client, now)).toEqual({ deleted: 0, error: "down" });
    db.fail({ table: "notices", op: "delete", message: 'relation "notices" does not exist', code: "42P01" });
    expect(await deleteOldNotices(db.client, now)).toEqual({ deleted: 0, error: null });
  });
});
