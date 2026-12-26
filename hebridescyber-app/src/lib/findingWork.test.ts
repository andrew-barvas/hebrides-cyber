import { describe, expect, it } from "vitest";
import {
  COMMENT_MAX,
  buildWorkStatusIndex,
  loadCommentCounts,
  loadWorkStatuses,
  normaliseCommentBody,
  toFindingComment,
  type CommentRow,
} from "./findingWork";
import { loadResolvedLifecycle } from "./findingBoard";
import type { SupabaseClient } from "@supabase/supabase-js";

function client(result: { data: unknown; error: { code?: string; message: string } | null } | Error) {
  const calls: Array<[string, unknown]> = [];
  const b: Record<string, unknown> = {
    select: () => b,
    eq: (c: string, v: unknown) => (calls.push([c, v]), b),
    gte: (c: string, v: unknown) => (calls.push([c, v]), b),
    order: () => b,
    limit: () => b,
    // The page after the last row (pagedRead.ts asks for it): always empty here.
    gt: () => ({ order: () => ({ limit: async () => ({ data: [], error: null }) }) }),
    then: (resolve: (v: unknown) => unknown, reject: (e: unknown) => unknown) => (result instanceof Error ? Promise.reject(result).then(resolve, reject) : Promise.resolve(result).then(resolve)),
  };
  return { db: { from: () => b } as unknown as SupabaseClient, calls };
}

describe("normaliseCommentBody", () => {
  it("trims, normalises line endings and drops hidden control characters", () => {
    expect(normaliseCommentBody("  a\r\nb\rc\u0000d\u0007\te  ")).toEqual({ ok: true, body: "a\nb\ncd\te" });
  });

  it("keeps markup as typed: it is rendered as text", () => {
    expect(normaliseCommentBody("<script>alert(1)</script>")).toEqual({ ok: true, body: "<script>alert(1)</script>" });
  });

  it("refuses empty, missing or oversized text, counting characters not UTF-16 units", () => {
    expect(normaliseCommentBody(" \n ")).toEqual({ ok: false, error: "body: must not be empty" });
    expect(normaliseCommentBody(undefined)).toEqual({ ok: false, error: "body: is required" });
    expect(normaliseCommentBody("x".repeat(COMMENT_MAX + 1)).ok).toBe(false);
    expect(normaliseCommentBody("😀".repeat(COMMENT_MAX)).ok).toBe(true);
  });
});

describe("toFindingComment", () => {
  const row: CommentRow = { id: "c1", owner: "o1", target_host: "h", check_id: "x", author: "u1", body: "hi", created_at: "2026-12-01T00:00:00Z" };
  it("marks the caller's own and names the author", () => {
    expect(toFindingComment(row, "u1", new Map([["u1", "u1@x.test"]]))).toEqual({ id: "c1", body: "hi", createdAt: row.created_at, authorEmail: "u1@x.test", mine: true });
    expect(toFindingComment(row, "u2", new Map()).mine).toBe(false);
    expect(toFindingComment({ ...row, author: null }, "u2", new Map())).toMatchObject({ authorEmail: null, mine: false });
  });
});

describe("loaders", () => {
  it("loads work statuses, dropping unknown values", async () => {
    const { db, calls } = client({ data: [{ id: "1", target_host: "h", check_id: "a", status: "mitigated" }, { id: "2", target_host: "h", check_id: "b", status: "nope" }], error: null });
    const loaded = await loadWorkStatuses(db, "o1");
    expect(loaded).toMatchObject({ available: true, error: null });
    expect(loaded.rows).toHaveLength(1);
    expect(calls).toEqual([["owner", "o1"], ["owner", "o1"]]); // both pages, both for this account
  });

  it("reports a missing table as unavailable and other failures as errors", async () => {
    expect(await loadWorkStatuses(client({ data: null, error: { code: "42P01", message: "x" } }).db, "o1")).toEqual({ rows: [], available: false, error: null });
    expect(await loadWorkStatuses(client({ data: null, error: { message: "boom" } }).db, "o1")).toEqual({ rows: [], available: true, error: "boom" });
    expect(await loadWorkStatuses(client(new Error("down")).db, "o1")).toEqual({ rows: [], available: true, error: "down" });
  });

  it("indexes work statuses by host and checkId", () => {
    const index = buildWorkStatusIndex([{ owner: "o1", target_host: "Shop.Example", check_id: "a", status: "in_progress", set_by: null, set_at: "t" }]);
    expect(index.get("shop.example", "a")?.status).toBe("in_progress");
    expect(index.get("shop.example", "b")).toBeUndefined();
  });

  it("counts comments per finding, and none on any failure", async () => {
    const counts = await loadCommentCounts(client({ data: [{ id: "1", target_host: "H", check_id: "a" }, { id: "2", target_host: "h", check_id: "a" }, { id: "3", target_host: "h", check_id: "b" }], error: null }).db, "o1");
    expect([...counts]).toEqual([["h a", 2], ["h b", 1]]);
    expect((await loadCommentCounts(client({ data: null, error: { message: "x" } }).db, "o1")).size).toBe(0);
    expect((await loadCommentCounts(client(new Error("down")).db, "o1")).size).toBe(0);
  });

  it("loads findings resolved in the last 30 days", async () => {
    const now = new Date("2026-12-31T00:00:00Z");
    const { db, calls } = client({ data: [{ check_id: "a" }], error: null });
    expect(await loadResolvedLifecycle(db, "o1", now)).toEqual({ rows: [{ check_id: "a" }], error: null });
    expect(calls).toEqual([["owner", "o1"], ["resolved_at", "2026-12-01T00:00:00.000Z"]]);
    expect(await loadResolvedLifecycle(client({ data: null, error: { message: "boom" } }).db, "o1", now)).toEqual({ rows: [], error: "boom" });
  });
});
