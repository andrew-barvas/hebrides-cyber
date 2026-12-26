import { describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { lastAuditCheck, sealAndCheckAuditLog } from "./auditSeal";

type Reply = { data?: unknown; error?: { message: string; code?: string } | null };
const SEAL = "c".repeat(64);

function db(replies: Record<string, Reply>) {
  const rpc = vi.fn(async (name: string) => ({ data: null, error: null, ...replies[name] }));
  return { rpc, client: { rpc } as unknown as SupabaseClient };
}

describe("sealAndCheckAuditLog", () => {
  it("seals first, then checks, and prints the newest seal", async () => {
    const { rpc, client } = db({ check_audit_log: { data: { sealed_through: "2026-12-25", seal: SEAL, problems: [] } } });
    expect(await sealAndCheckAuditLog(client)).toEqual({ ok: true, lines: [`activity log: nothing changed. Sealed to 2026-12-25, seal ${SEAL}`] });
    expect(rpc.mock.calls.map((c) => c[0])).toEqual(["seal_audit_log", "check_audit_log"]);
  });

  it("fails on any problem, naming the day and nothing about the entry", async () => {
    const problems = Array.from({ length: 23 }, () => ({ kind: "entry", day: "2026-12-20" }));
    const { ok, lines } = await sealAndCheckAuditLog(db({ check_audit_log: { data: { sealed_through: "2026-12-25", seal: SEAL, problems } } }).client);
    expect(ok).toBe(false);
    expect(lines).toHaveLength(21);
    expect(lines[0]).toBe("activity log: 2026-12-20: an entry no longer matches its fingerprint");
    expect(lines[20]).toContain("3 more");
  });

  it("never calls a failed or empty check a pass", async () => {
    expect((await sealAndCheckAuditLog(db({ seal_audit_log: { error: { message: "down" } } }).client)).ok).toBe(false);
    expect((await sealAndCheckAuditLog(db({ check_audit_log: { error: { message: "down" } } }).client)).ok).toBe(false);
    expect((await sealAndCheckAuditLog(db({}).client)).ok).toBe(false);
  });

  it("waits quietly for the migration", async () => {
    const missing = { error: { message: "Could not find the function public.seal_audit_log", code: "PGRST202" } };
    expect(await sealAndCheckAuditLog(db({ seal_audit_log: missing }).client)).toMatchObject({ ok: true });
  });
});

describe("lastAuditCheck", () => {
  const reading = (reply: Reply) => ({ from: () => ({ select: () => ({ maybeSingle: async () => ({ data: null, error: null, ...reply }) }) }) }) as unknown as SupabaseClient;
  it("tells no check yet from one it couldn't read", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect(await lastAuditCheck(reading({}))).toBeNull();
    expect(await lastAuditCheck(reading({ error: { message: "down" } }))).toBe("unknown");
    expect(await lastAuditCheck(reading({ data: { checked_at: "2026-12-26T04:00:00Z", ok: true } }))).toEqual({ checked_at: "2026-12-26T04:00:00Z", ok: true });
  });
});
