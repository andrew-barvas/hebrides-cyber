import { describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { lastAuditCheck, readSealCopy, sealAndCheckAuditLog } from "./auditSeal";

type Reply = { data?: unknown; error?: { message: string; code?: string } | null };
const SEAL = "c".repeat(64);
const GOOD = { sealed_through: "2026-12-25", seal: SEAL, problems: [], explained: 0, redacted: 4 };

function db(check: Reply, seals: Reply[] = [{ data: 0 }]) {
  const queue = [...seals];
  const rpc = vi.fn(async (name: string, _args?: unknown) => ({ data: null, error: null, ...(name === "seal_audit_log" ? (queue.length > 1 ? queue.shift()! : queue[0]) : check) }));
  return { rpc, client: { rpc } as unknown as SupabaseClient };
}

describe("sealAndCheckAuditLog", () => {
  it("seals until nothing is left, checks against the copy, and gives the next copy to keep", async () => {
    const { rpc, client } = db({ data: GOOD }, [{ data: 31 }, { data: 5 }, { data: 0 }]);
    const copy = { day: "2026-12-24", seal: "d".repeat(64) };
    const got = await sealAndCheckAuditLog(client, copy);
    expect(got).toMatchObject({ ok: true, keep: { day: "2026-12-25", seal: SEAL } });
    expect(got.lines.join("\n")).toContain("compared with the seal kept for 2026-12-24");
    expect(got.lines.join("\n")).toContain("removed: 4");
    expect(rpc.mock.calls.map((c) => c[0])).toEqual(["seal_audit_log", "seal_audit_log", "seal_audit_log", "check_audit_log"]);
    expect(rpc).toHaveBeenLastCalledWith("check_audit_log", { p_day: "2026-12-24", p_seal: "d".repeat(64) });
  });

  it("says when there was no copy to compare with, and how many days were already looked into", async () => {
    const { lines } = await sealAndCheckAuditLog(db({ data: { ...GOOD, explained: 2 } }).client);
    expect(lines.join("\n")).toMatch(/already looked into: 2[\s\S]*no seal kept outside/);
  });

  it("fails on any problem, naming the day and nothing about the entry, and keeps the old copy", async () => {
    const problems = [{ kind: "copy", day: "2026-12-19" }, ...Array.from({ length: 22 }, () => ({ kind: "entry", day: "2026-12-20" }))];
    const { ok, lines, keep } = await sealAndCheckAuditLog(db({ data: { ...GOOD, problems } }).client);
    expect(ok).toBe(false);
    expect(keep).toBeNull();
    expect(lines).toHaveLength(21);
    expect(lines[0]).toBe("activity log: 2026-12-19: the day's seal isn't the one we kept outside the database");
    expect(lines[1]).toBe("activity log: 2026-12-20: an entry no longer matches its fingerprint");
    expect(lines[20]).toContain("3 more");
  });

  it("never calls a failed, empty or endless run a pass", async () => {
    const down = { error: { message: "down" } };
    for (const { client } of [db({ data: GOOD }, [down]), db(down), db({}), db({ data: GOOD }, [{ data: 31 }])]) expect(await sealAndCheckAuditLog(client)).toMatchObject({ ok: false, keep: null });
  });

  it("waits quietly for the migration", async () => {
    const missing = { error: { message: "Could not find the function public.seal_audit_log", code: "PGRST202" } };
    expect(await sealAndCheckAuditLog(db({}, [missing]).client)).toMatchObject({ ok: true, keep: null });
  });
});

describe("readSealCopy", () => {
  it("takes back what was kept, and nothing else", () => {
    const copy = { day: "2026-12-25", seal: SEAL };
    expect(readSealCopy(JSON.stringify(copy))).toEqual(copy);
    for (const bad of ["", "{}", "null", JSON.stringify({ ...copy, day: "yesterday" }), JSON.stringify({ ...copy, seal: "x" })]) expect(readSealCopy(bad), bad).toBeNull();
  });
});

describe("lastAuditCheck", () => {
  const reading = (reply: Reply) => ({ from: () => ({ select: () => ({ maybeSingle: async () => ({ data: null, error: null, ...reply }) }) }) }) as unknown as SupabaseClient;
  it("tells no check yet from one it couldn't read", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    expect(await lastAuditCheck(reading({}))).toBeNull();
    expect(await lastAuditCheck(reading({ error: { message: "down" } }))).toBe("unknown");
    expect(await lastAuditCheck(reading({ data: { checked_at: "2026-12-26T04:00:00Z", ok: true, explained: 0 } }))).toEqual({ checked_at: "2026-12-26T04:00:00Z", ok: true, explained: 0 });
  });
});
