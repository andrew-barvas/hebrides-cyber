import { describe, expect, it } from "vitest";
import { invitable, readInviteDomains } from "./inviteDomains";
import { memoryDb } from "./threatWatch/testDb";

describe("who can be invited", () => {
  it("is anyone until a domain is chosen, then only that exact domain", () => {
    expect(invitable("sam@anything.example", [])).toBe(true);
    expect(invitable("Sam@Example.COM", ["example.com"])).toBe(true);
    for (const e of ["sam@notexample.com", "sam@mail.example.com", "sam@example.com.evil.test", "sam", ""]) expect(invitable(e, ["example.com"]), e).toBe(false);
  });

  it("is open before the migration, but a failed read never opens it", async () => {
    const db = memoryDb({ teams: [{ id: "t1", invite_domains: ["example.com"] }] });
    expect(await readInviteDomains(db.client, "t1")).toEqual(["example.com"]);
    db.fail({ table: "teams", op: "select", message: "no such column", code: "42703", once: true });
    expect(await readInviteDomains(db.client, "t1")).toEqual([]);
    db.fail({ table: "teams", op: "select", message: "timeout" });
    await expect(readInviteDomains(db.client, "t1")).rejects.toThrow("timeout");
  });
});
