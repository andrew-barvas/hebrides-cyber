import { describe, expect, it } from "vitest";
import { tokenNotice } from "./tokenNotice";

const now = new Date("2027-03-01T00:00:00.000Z");
const row = (over: object = {}) => ({ revoked_at: null, last_seen_at: "2027-02-28T00:00:00.000Z", token_expires_at: "2027-03-30T00:00:00.000Z", token_issued_at: "2027-02-28T00:00:00.000Z", token_reused_at: null, ...over });

describe("tokenNotice", () => {
  it("says nothing for a healthy or a revoked device", () => {
    expect(tokenNotice(row(), now)).toBeNull();
    expect(tokenNotice(row({ revoked_at: "x", token_expires_at: "2027-01-01", token_reused_at: "2027-02-28" }), now)).toBeNull();
  });

  it("says when a token expired, was reused lately, or isn't being renewed", () => {
    expect(tokenNotice(row({ token_expires_at: "2027-03-01T00:00:00.000Z" }), now)).toBe("expired");
    expect(tokenNotice(row({ token_reused_at: "2027-02-20T00:00:00.000Z" }), now)).toBe("reused");
    expect(tokenNotice(row({ token_reused_at: "2027-01-20T00:00:00.000Z" }), now)).toBeNull();
    expect(tokenNotice(row({ token_issued_at: "2027-01-20T00:00:00.000Z" }), now)).toBe("not_renewing");
    expect(tokenNotice(row({ token_issued_at: "2027-01-20T00:00:00.000Z", last_seen_at: null }), now)).toBeNull();
  });
});
