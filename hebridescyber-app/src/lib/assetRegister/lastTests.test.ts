// @vitest-environment node
import { describe, expect, it } from "vitest";
import { memoryDb } from "../threatWatch/testDb";
import { loadLastTests } from "./lastTests";

const report = (id: string, engagement_id: string, published_at: string | null, over = {}) => ({ id, engagement_id, owner: "o1", status: published_at ? "published" : "draft", published_at, ...over });
const scope = (id: string, engagement_id: string, host: string, over = {}) => ({ id, engagement_id, owner: "o1", host, included: true, removed_at: null, ...over });
const db = (over: Record<string, Array<Record<string, unknown>>> = {}) =>
  memoryDb({
    engagements: [{ id: "e1", owner: "o1", reference: "ENG-1" }, { id: "e2", owner: "o1", reference: "ENG-2" }, { id: "e3", owner: "o1", reference: "ENG-3" }, { id: "x", owner: "o2", reference: "THEIRS" }],
    engagement_reports: [report("r1", "e1", "2026-03-01T10:00:00Z"), report("r2", "e2", "2026-11-05T10:00:00Z"), report("r3", "e3", null), report("rx", "x", "2026-12-01T10:00:00Z", { owner: "o2" })],
    engagement_scope_hosts: [
      scope("s1", "e1", "shop.example"),
      scope("s2", "e2", "shop.example"),
      scope("s3", "e1", "api.example"),
      scope("s4", "e2", "left-out.example", { included: false }),
      scope("s5", "e2", "removed.example", { removed_at: "2026-10-01T00:00:00Z" }),
      scope("s6", "e3", "draft.example"),
      scope("sx", "x", "theirs.example", { owner: "o2" }),
    ],
    engagement_report_items: [
      { id: "i1", report_id: "r2", host: "shop.example", retested_at: "2026-12-10T10:00:00Z" },
      { id: "i2", report_id: "r2", host: "shop.example", retested_at: "2026-12-20T10:00:00Z" },
      { id: "i3", report_id: "r1", host: "api.example", retested_at: null },
    ],
    ...over,
  });

describe("when each website was last in a penetration test", () => {
  it("is the newest published report it was in the scope of, with its latest retest", async () => {
    const read = await loadLastTests(db().client, "o1");
    if (!read.ok) throw new Error("not read");
    expect(Object.fromEntries(read.byHost)).toEqual({
      "shop.example": { on: "2026-11-05", reference: "ENG-2", engagementId: "e2", retestedOn: "2026-12-20" },
      "api.example": { on: "2026-03-01", reference: "ENG-1", engagementId: "e1", retestedOn: null },
    });
  });

  it.each(["engagement_reports", "engagements", "engagement_scope_hosts", "engagement_report_items"])("isn't 'never tested' when %s can't be read", async (table) => {
    const d = db();
    d.fail({ table, op: "select", message: "timeout" });
    expect(await loadLastTests(d.client, "o1")).toMatchObject({ ok: false });
  });

  it("is nothing for an account with no published report", async () => {
    expect(await loadLastTests(db({ engagement_reports: [] }).client, "o1")).toEqual({ ok: true, byHost: new Map() });
  });
});
