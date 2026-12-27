import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { sessionMayAct } from "./sessionAssurance";
import { SIGN_IN_DAYS, signedInAt, signInTooOld } from "./signInAge";

const now = new Date("2026-12-27T12:00:00Z");
const daysAgo = (d: number) => Math.floor(now.getTime() / 1000 - d * 86_400);
const token = (claims: unknown) => `h.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.s`;
const signIn = (...days: number[]) => token({ aal: "aal2", name: "Åsa ✓", amr: days.map((d) => ({ method: "otp", timestamp: daysAgo(d) })) });

describe("how old a sign-in is", () => {
  it("counts from the first step, not the second", () => {
    expect(signedInAt(signIn(1, 31))?.getTime()).toBe(daysAgo(31) * 1000);
    expect([signInTooOld(signIn(1, 31), now), signInTooOld(signIn(1), now)]).toEqual([true, false]);
  });

  it("ends exactly at the limit", () => {
    expect(signInTooOld(signIn(SIGN_IN_DAYS), now)).toBe(true);
    expect(signInTooOld(signIn(SIGN_IN_DAYS), new Date(now.getTime() - 1000))).toBe(false);
  });

  it("says nothing about a token that doesn't", () => {
    for (const t of ["", "tok", "a.%%%.c", token({}), token({ amr: "otp" }), token({ amr: [null, { method: "otp" }, { timestamp: "1" }] })]) {
      expect([signedInAt(t), signInTooOld(t, now)]).toEqual([null, false]);
    }
  });

  it("refuses an old sign-in even with its second step done", () => {
    const user = { factors: [{ status: "verified" }] } as Parameters<typeof sessionMayAct>[0];
    const old = token({ aal: "aal2", amr: [{ method: "otp", timestamp: 1 }] });
    const fresh = token({ aal: "aal2", amr: [{ method: "otp", timestamp: Math.floor(Date.now() / 1000) }] });
    expect([sessionMayAct(user, old), sessionMayAct(user, fresh), sessionMayAct(user, token({ aal: "aal1" }))]).toEqual([false, true, false]);
  });

  it("is the same number of days as the database", () => {
    const sql = readFileSync("sql/migrations/155_sign_in_age.sql", "utf8");
    expect([...sql.matchAll(/interval '(\d+) days'/g)].map((m) => Number(m[1]))).toEqual([SIGN_IN_DAYS, SIGN_IN_DAYS]);
  });
});
