import type { SupabaseClient } from "@supabase/supabase-js";
import { describe, expect, it, vi } from "vitest";
import { deleteOldSignIns } from "./signInRetention";

const answering = (reply: object) => ({ rpc: vi.fn(async () => reply) }) as unknown as SupabaseClient;

describe("deleteOldSignIns", () => {
  it("says how many went, and reports a failure rather than none", async () => {
    expect(await deleteOldSignIns(answering({ data: 3, error: null }))).toEqual({ deleted: 3, error: null });
    expect(await deleteOldSignIns(answering({ data: null, error: { message: "down" } }))).toEqual({ deleted: 0, error: "down" });
    expect(await deleteOldSignIns(answering({ data: null, error: { code: "PGRST202", message: "no function" } }))).toEqual({ deleted: 0, error: null });
  });
});
