// The same functions as teamAccess.test.ts, over rows that are really filtered:
// a fake that ignores .eq() can't tell a team's members from everyone else's.
import { describe, expect, it } from "vitest";
import { accountRole, callerCanActFor, readViewableAccounts } from "./teamAccess";
import { memoryDb } from "./threatWatch/testDb";

const db = () =>
  memoryDb({
    teams: [
      { id: "t1", owner_id: "o1", two_step_required_from: null },
      { id: "t2", owner_id: "o2", two_step_required_from: null },
    ],
    team_members: [
      { id: "m1", team_id: "t1", user_id: "dev", role: "developer" },
      { id: "m2", team_id: "t2", user_id: "other-admin", role: "admin" },
      { id: "m3", team_id: "t2", user_id: "dev", role: "auditor" },
    ],
    users: [
      { id: "o1", email: "one@example.com" },
      { id: "o2", email: "two@example.com" },
    ],
  });

describe("team access over real rows", () => {
  it("is decided by this person's row on this team", async () => {
    const d = db();
    expect(await callerCanActFor(d.client, "dev", "o1")).toBe(true);
    // Reads only on the second team, whatever they may do on the first.
    expect(await callerCanActFor(d.client, "dev", "o2")).toBe(false);
    // Somebody else's membership is not theirs.
    expect(await callerCanActFor(d.client, "other-admin", "o1")).toBe(false);
    expect(await callerCanActFor(d.client, "nobody", "o1")).toBe(false);
    expect(await accountRole(d.client, "dev", "o1")).toBe("developer");
    expect(await accountRole(d.client, "dev", "o2")).toBe("auditor");
    expect(await accountRole(d.client, "other-admin", "o1")).toBeNull();
  });

  it("lists only the accounts this person is on", async () => {
    const d = db();
    expect(await readViewableAccounts(d.client, "other-admin")).toEqual({ ok: true, accounts: [{ ownerId: "o2", email: "two@example.com", role: "admin" }] });
    expect(await readViewableAccounts(d.client, "nobody")).toEqual({ ok: true, accounts: [] });
  });

  it("refuses to act when the team's two-step rule can't be checked", async () => {
    const d = db();
    d.rows("teams")[0].two_step_required_from = "2026-01-01T00:00:00Z";
    d.functions.has_two_step = () => {
      throw new Error("down");
    };
    expect(await callerCanActFor(d.client, "dev", "o1")).toBe(false);
    d.functions.has_two_step = () => false;
    expect(await callerCanActFor(d.client, "dev", "o1")).toBe(false);
    d.functions.has_two_step = () => true;
    expect(await callerCanActFor(d.client, "dev", "o1")).toBe(true);
  });

  it("says it couldn't tell, not that they aren't a member, when the read fails", async () => {
    for (const table of ["teams", "team_members"]) {
      const d = db();
      d.fail({ table, op: "select", message: "down" });
      await expect(accountRole(d.client, "dev", "o1"), table).rejects.toThrow(/Could not read the team/);
    }
  });
});
