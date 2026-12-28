import { describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { recordTermsAcceptance, TERMS_UPDATED, TERMS_VERSION } from "./terms";

const NOW = new Date("2026-12-24T10:00:00Z");

/** Applies the filters to one row, as PostgREST would. */
function fakeDb(row: Record<string, unknown>, error: { message: string; code?: string } | null = null) {
  const audit: Record<string, unknown>[] = [];
  const db = {
    from: (table: string) => {
      if (table === "audit_logs") return { insert: async (entry: Record<string, unknown>) => (audit.push(entry), { error: null }) };
      let patch: Record<string, unknown> = {};
      let id: unknown;
      const q = {
        update: (p: Record<string, unknown>) => ((patch = p), q),
        eq: (_c: string, v: unknown) => ((id = v), q),
        or: (filter: string) => {
          expect(filter).toBe(`terms_version.is.null,terms_version.neq.${TERMS_VERSION}`);
          return q;
        },
        select: async () => {
          if (error) return { data: null, error };
          if (row.id !== id || row.terms_version === TERMS_VERSION) return { data: [], error: null };
          Object.assign(row, patch);
          return { data: [{ id }], error: null };
        },
      };
      return q;
    },
  } as unknown as SupabaseClient;
  return { db, audit };
}

describe("terms version", () => {
  it("is the date shown on the terms page", () => {
    expect(TERMS_VERSION).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(TERMS_UPDATED).toBe("18 December 2026");
  });
});

describe("recordTermsAcceptance", () => {
  it("records the version and time, and adds an audit entry", async () => {
    const row = { id: "u1", terms_version: null as string | null, terms_accepted_at: null as string | null };
    const { db, audit } = fakeDb(row);
    expect(await recordTermsAcceptance(db, { id: "u1", email: "a@example.test" }, "sign_up", NOW)).toEqual({ ok: true, recorded: true });
    expect(row).toMatchObject({ terms_version: TERMS_VERSION, terms_accepted_at: NOW.toISOString() });
    expect(audit).toHaveLength(1);
    expect(audit[0]).toMatchObject({ action: "account.terms_accepted", metadata: { version: TERMS_VERSION, where: "sign_up" } });
  });

  it("keeps the first time when the same version is accepted again", async () => {
    const row = { id: "u1", terms_version: TERMS_VERSION, terms_accepted_at: "2026-12-20T00:00:00Z" };
    const { db, audit } = fakeDb(row);
    expect(await recordTermsAcceptance(db, { id: "u1", email: null }, "prompt", NOW)).toEqual({ ok: true, recorded: false });
    expect(row.terms_accepted_at).toBe("2026-12-20T00:00:00Z");
    expect(audit).toEqual([]);
  });

  it("reports a failed write", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const { db, audit } = fakeDb({ id: "u1" }, { message: "down" });
    expect(await recordTermsAcceptance(db, { id: "u1", email: null }, "prompt", NOW)).toMatchObject({ ok: false, error: { message: "down" } });
    expect(audit).toEqual([]);
    vi.restoreAllMocks();
  });
});
