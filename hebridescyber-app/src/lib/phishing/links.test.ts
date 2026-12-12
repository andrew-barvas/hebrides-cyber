import { describe, expect, it } from "vitest";
import { lessonUrl, signAssignmentToken, signRecipientToken, signTestToken, tokenHash, trainingUrl, verifyToken, TEST_LINK_TTL_MS } from "./links";

const SECRET = "s".repeat(40);
const ID = "0f8fad5b-d9cb-469f-a165-70867728950e";

describe("signed tokens", () => {
  it("round-trips a recipient token", () => {
    const t = signRecipientToken(SECRET, ID);
    expect(t.startsWith(`r.${ID}.`)).toBe(true);
    expect(verifyToken(SECRET, t)).toEqual({ kind: "r", id: ID });
  });

  it("round-trips an assignment token", () => {
    expect(verifyToken(SECRET, signAssignmentToken(SECRET, ID))).toEqual({ kind: "a", id: ID });
  });

  it("refuses a token signed with another secret, or edited", () => {
    const t = signRecipientToken(SECRET, ID);
    expect(verifyToken("x".repeat(40), t)).toBeNull();
    expect(verifyToken(SECRET, t.replace(`r.${ID}`, `a.${ID}`))).toBeNull();
    expect(verifyToken(SECRET, t.replace(ID, "1f8fad5b-d9cb-469f-a165-70867728950e"))).toBeNull();
    expect(verifyToken(SECRET, `${t.slice(0, -1)}A`)).toBeNull();
  });

  it("refuses junk and a missing secret", () => {
    expect(verifyToken(null, signRecipientToken(SECRET, ID))).toBeNull();
    for (const junk of [undefined, 42, "", "abc", "r.notauuid.sig", "x".repeat(300)]) expect(verifyToken(SECRET, junk)).toBeNull();
  });

  it("refuses ids that aren't uuids when signing", () => {
    expect(() => signRecipientToken(SECRET, "nope")).toThrow();
    expect(() => signAssignmentToken(SECRET, "nope")).toThrow();
    expect(() => signTestToken(SECRET, "nope")).toThrow();
  });

  it("expires test tokens", () => {
    const now = new Date("2026-12-12T10:00:00Z");
    const t = signTestToken(SECRET, ID, now);
    const ok = verifyToken(SECRET, t, now);
    expect(ok?.kind).toBe("t");
    expect(verifyToken(SECRET, t, new Date(now.getTime() + TEST_LINK_TTL_MS + 1000))).toBeNull();
  });

  it("refuses a token with the wrong number of parts for its kind", () => {
    const sig = signRecipientToken(SECRET, ID).split(".").pop();
    expect(verifyToken(SECRET, `t.${ID}.${sig}`)).toBeNull();
  });

  it("hashes tokens to SHA-256 hex", () => {
    expect(tokenHash("abc")).toMatch(/^[0-9a-f]{64}$/);
    expect(tokenHash("abc")).toBe(tokenHash("abc"));
  });

  it("builds lesson and training urls", () => {
    expect(lessonUrl("https://x.test/", "r.a.b")).toBe("https://x.test/lesson/r.a.b");
    expect(trainingUrl("https://x.test", "a.a.b")).toBe("https://x.test/training/a.a.b");
  });
});
