import { describe, expect, it } from "vitest";
import { activityDetails } from "./activityText";

describe("activityDetails", () => {
  it("reads as words, without our own ids", () => {
    expect(activityDetails({ email: "m@example.test", from: "member", new_role: "auditor", threat_id: "11111111-1111-4111-8111-111111111111" })).toBe("email: m@example.test · from: member · to: auditor");
  });
  it("shortens long lists, and copes with dates, switches and items", () => {
    expect(activityDetails({ hosts: ["a", "b", "c", "d", "e", "f", "g"] })).toBe("hosts: a, b, c, d, e and 2 more");
    expect(activityDetails({ expires_at: "2027-01-02T09:00:00Z", on: false, count: 0 })).toBe("until: 2027-01-02 · on: no · count: 0");
    expect(activityDetails({ items: [{ host: "a.test", check_id: "headers.csp-absent", state: "accepted_risk" }] })).toBe("items: a.test headers.csp-absent accepted_risk");
    expect(activityDetails(null)).toBe("");
  });
});
