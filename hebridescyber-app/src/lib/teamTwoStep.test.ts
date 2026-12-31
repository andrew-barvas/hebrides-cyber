import { describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { accountRole, callerCanActFor, callerCanView, readViewableAccounts } from "./teamAccess";
import { resolveRegisterRole } from "./assetRegister/access";
import { emailsOf, recipientIds } from "./threatWatch/alerts";

const recipientsFor = async (...args: Parameters<typeof recipientIds>) => emailsOf(args[0], await recipientIds(...args));

const OWNER = "owner-1";
const MEMBER = "member-1";
const PAST = "2026-01-01T00:00:00Z";
const FUTURE = "2999-01-01T00:00:00Z";

/** One team, one admin on it. `ready` is what the database says about their authenticator; "down" fails the read. */
function db(from: string | null, ready: boolean | "down") {
  const rows: Record<string, Array<Record<string, unknown>>> = {
    teams: [{ id: "t1", owner_id: OWNER, two_step_required_from: from }],
    team_members: [{ team_id: "t1", user_id: MEMBER, role: "admin" }],
    users: [{ id: OWNER, email: "owner@example.test" }, { id: MEMBER, email: "member@example.test" }],
  };
  const rpc = vi.fn(async (name: string) =>
    ready === "down" ? { data: null, error: { message: "down" } } : { data: name === "has_two_step" ? ready : ready ? [] : [MEMBER], error: null });
  const client = {
    rpc,
    from: (table: string) => {
      let found = rows[table];
      const b: Record<string, unknown> = {
        select: () => b,
        eq: (k: string, v: unknown) => ((found = found.filter((r) => r[k] === v)), b),
        in: (k: string, v: unknown[]) => ((found = found.filter((r) => v.includes(r[k]))), b),
        maybeSingle: async () => ({ data: found[0] ?? null, error: null }),
        then: (ok: (v: unknown) => unknown) => Promise.resolve({ data: found, error: null }).then(ok),
      };
      return b;
    },
  } as unknown as SupabaseClient;
  return { client, rpc };
}

describe("a team that asks for two-step sign-in", () => {
  it("turns away a member without it, everywhere the server checks", async () => {
    const { client } = db(PAST, false);
    expect(await accountRole(client, MEMBER, OWNER)).toBeNull();
    expect(await callerCanActFor(client, MEMBER, OWNER)).toBe(false);
    expect(await callerCanView(client, MEMBER, OWNER)).toBe(false);
    expect(await readViewableAccounts(client, MEMBER)).toEqual({ ok: true, accounts: [] });
    expect(await resolveRegisterRole(client, MEMBER, OWNER)).toBeNull();
    expect(await recipientsFor(client, OWNER, true, [MEMBER])).toEqual(["owner@example.test"]);
  });

  it("lets in a member who has it", async () => {
    const { client } = db(PAST, true);
    expect(await accountRole(client, MEMBER, OWNER)).toBe("admin");
    expect(await callerCanActFor(client, MEMBER, OWNER)).toBe(true);
    expect(await callerCanView(client, MEMBER, OWNER)).toBe(true);
    expect(await resolveRegisterRole(client, MEMBER, OWNER)).toBe("admin");
    expect(await recipientsFor(client, OWNER, true, [])).toEqual(["owner@example.test", "member@example.test"]);
  });

  it.each([null, FUTURE])("asks nothing before its date (%s)", async (from) => {
    const { client, rpc } = db(from, false);
    expect(await accountRole(client, MEMBER, OWNER)).toBe("admin");
    expect(await callerCanActFor(client, MEMBER, OWNER)).toBe(true);
    expect(await callerCanView(client, MEMBER, OWNER)).toBe(true);
    expect(await resolveRegisterRole(client, MEMBER, OWNER)).toBe("admin");
    expect(await recipientsFor(client, OWNER, true, [])).toHaveLength(2);
    expect(rpc).not.toHaveBeenCalled();
  });

  it("never lets anyone in because the check failed, and never shuts the owner out", async () => {
    const { client } = db(PAST, "down");
    await expect(accountRole(client, MEMBER, OWNER)).rejects.toThrow("down");
    expect(await callerCanActFor(client, MEMBER, OWNER)).toBe(false);
    expect(await readViewableAccounts(client, MEMBER)).toEqual({ ok: false, error: expect.stringContaining("down") });
    expect(await resolveRegisterRole(client, MEMBER, OWNER)).toBe("error");
    await expect(recipientsFor(client, OWNER, true, [])).rejects.toThrow("down");
    expect(await accountRole(client, OWNER, OWNER)).toBe("owner");
  });
});
