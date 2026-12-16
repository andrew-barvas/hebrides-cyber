import { describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { AUDIT_LOG_RETENTION_DAYS, deleteOldAuditLogs } from "./auditRetention";

function fakeDb(reply: { count?: number | null; error?: { message: string } | null }) {
  const lt = vi.fn(async () => ({ count: reply.count ?? null, error: reply.error ?? null }));
  const del = vi.fn(() => ({ lt }));
  const from = vi.fn(() => ({ delete: del }));
  return { db: { from } as unknown as SupabaseClient, from, del, lt };
}

describe("deleteOldAuditLogs", () => {
  it("deletes entries older than 12 months and reports the true count", async () => {
    const { db, from, del, lt } = fakeDb({ count: 2500 });
    expect(await deleteOldAuditLogs(db, new Date("2027-12-16T04:00:00Z"))).toEqual({ deleted: 2500, error: null });
    expect(AUDIT_LOG_RETENTION_DAYS).toBe(365);
    expect(from).toHaveBeenCalledWith("audit_logs");
    expect(del).toHaveBeenCalledWith({ count: "exact" });
    expect(lt).toHaveBeenCalledWith("created_at", "2026-12-16T04:00:00.000Z");
  });

  it("reports a failure instead of nothing to delete", async () => {
    expect(await deleteOldAuditLogs(fakeDb({ error: { message: "db down" } }).db)).toEqual({ deleted: 0, error: "db down" });
  });
});
