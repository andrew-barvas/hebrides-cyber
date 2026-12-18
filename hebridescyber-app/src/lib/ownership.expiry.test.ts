// isDomainVerified and verification expiry (migration 106), apart from
// ownership.test.ts, whose DNS module mock these reads don't need.
import { describe, it, expect } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { isDomainVerified } from "./ownership";

describe("isDomainVerified and verification expiry (migration 106)", () => {
  // users answers is_admin; each verifications read takes the next answer.
  const db = (verificationAnswers: { data: unknown; error: unknown }[], isAdmin = false) => {
    const selects: string[] = [];
    const client = {
      from: (table: string) => {
        const b: Record<string, unknown> = {};
        b.select = (cols: string) => {
          if (table === "verifications") selects.push(cols);
          return b;
        };
        b.eq = () => b;
        b.maybeSingle = async () => (table === "users" ? { data: { is_admin: isAdmin }, error: null } : (verificationAnswers.shift() ?? { data: null, error: null }));
        return b;
      },
    } as unknown as SupabaseClient;
    return { client, selects };
  };
  const future = new Date(Date.now() + 86_400_000).toISOString();
  const past = new Date(Date.now() - 86_400_000).toISOString();

  it("counts a verification until it expires, and not after", async () => {
    await expect(isDomainVerified(db([{ data: { verified_at: "2026-09-01T00:00:00Z", expires_at: future }, error: null }]).client, "o1", "https://shop.example/")).resolves.toBe(true);
    await expect(isDomainVerified(db([{ data: { verified_at: "2026-09-01T00:00:00Z", expires_at: past }, error: null }]).client, "o1", "https://shop.example/")).resolves.toBe(false);
  });

  it("before 106 is applied (column missing), falls back to verified_at alone", async () => {
    const { client, selects } = db([
      { data: null, error: { code: "42703", message: 'column verifications.expires_at does not exist' } },
      { data: { verified_at: "2026-09-01T00:00:00Z" }, error: null },
    ]);
    await expect(isDomainVerified(client, "o1", "https://shop.example/")).resolves.toBe(true);
    expect(selects).toEqual(["verified_at, expires_at", "verified_at"]);
  });

  it("treats any other read error as not verified", async () => {
    await expect(isDomainVerified(db([{ data: null, error: { code: "57014", message: "timeout" } }]).client, "o1", "https://shop.example/")).resolves.toBe(false);
  });
});
