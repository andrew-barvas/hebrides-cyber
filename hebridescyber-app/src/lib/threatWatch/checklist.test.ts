import { beforeEach, describe, expect, it } from "vitest";
import { buildChecklist, everExposed, setChecklistItem } from "./checklist";
import { memoryDb, type MemoryDb } from "./testDb";

const STEPS = [
  { text: "Rotate the machine keys.", linkUrl: "https://vendor.example/keys" },
  { text: "Review the web server logs.", linkUrl: null },
];
const NOW = new Date("2026-12-15T09:00:00.000Z");

describe("everExposed", () => {
  it("is about Exposed at any point, not Possibly exposed", () => {
    expect(everExposed("exposed", [])).toBe(true);
    expect(everExposed("not_seen", [{ kind: "verdict_changed", from_value: "exposed", to_value: "not_seen" }])).toBe(true);
    expect(everExposed("not_seen", [{ kind: "first_assessed", from_value: null, to_value: "exposed" }])).toBe(true);
    expect(everExposed("possibly_exposed", [{ kind: "first_assessed", from_value: null, to_value: "possibly_exposed" }])).toBe(false);
    expect(everExposed("not_seen", [{ kind: "opened", from_value: null, to_value: "open" }])).toBe(false);
  });
});

describe("buildChecklist", () => {
  it("drops a tick made against other wording", () => {
    const tick = { item_position: 0, item_text: STEPS[0].text, completed_by: "u1", completed_at: NOW.toISOString() };
    expect(buildChecklist(STEPS, [tick])).toEqual([
      { position: 0, ...STEPS[0], done: { by: "u1", at: NOW.toISOString() } },
      { position: 1, ...STEPS[1], done: null },
    ]);
    expect(buildChecklist(STEPS, [{ ...tick, item_text: "Something else." }])[0].done).toBeNull();
  });
});

describe("setChecklistItem", () => {
  let db: MemoryDb;
  beforeEach(() => {
    db = memoryDb({ users: [] });
  });
  const set = (position: number, done: boolean, steps = STEPS as Array<{ text: string; linkUrl: string | null }>) =>
    setChecklistItem(db.client, { ownerId: "o1", actorId: "u1", exposureId: "e1", threatId: "t1", steps, position, done, now: NOW });

  it("records who ticked what and when, once, and audits it", async () => {
    expect(await set(0, true)).toEqual({ ok: true });
    expect(await set(0, true)).toEqual({ ok: true });
    expect(db.rows("threat_checklist_progress")).toHaveLength(1);
    expect(db.rows("threat_checklist_progress")[0]).toMatchObject({ owner: "o1", exposure_id: "e1", item_position: 0, item_text: STEPS[0].text, completed_by: "u1", completed_at: NOW.toISOString() });
    expect(db.rows("audit_logs").map((a) => a.action)).toEqual(["threat_checklist.item_completed"]);
    expect(await set(0, false)).toEqual({ ok: true });
    expect(db.rows("threat_checklist_progress")).toHaveLength(0);
    expect(db.rows("audit_logs").map((a) => a.action)).toEqual(["threat_checklist.item_completed", "threat_checklist.item_reopened"]);
  });

  it("ticking a reworded step replaces the old tick", async () => {
    await set(0, true);
    await set(0, true, [{ text: "Rotate every key.", linkUrl: null }]);
    expect(db.rows("threat_checklist_progress").map((t) => t.item_text)).toEqual(["Rotate every key."]);
  });

  it("refuses a step that isn't there, and says when it can't save", async () => {
    expect(await set(9, true)).toMatchObject({ ok: false, status: 404 });
    db.fail({ table: "threat_checklist_progress", op: "select", message: "none", code: "42P01", once: true });
    expect(await set(0, true)).toMatchObject({ ok: false, status: 503 });
    db.fail({ table: "threat_checklist_progress", op: "select", message: "boom", once: true });
    expect(await set(0, true)).toMatchObject({ ok: false, status: 500 });
    db.fail({ table: "threat_checklist_progress", op: "upsert", message: "boom", once: true });
    expect(await set(0, true)).toMatchObject({ ok: false, status: 500 });
    expect(db.rows("audit_logs")).toHaveLength(0);
  });
});
