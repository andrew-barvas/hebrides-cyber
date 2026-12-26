import { describe, it, expect } from "vitest";
import { AUDIT_TIERS, isAuditTierId, getAuditTier } from "./auditTiers";

describe("isAuditTierId", () => {
  it("accepts every tier on sale", () => {
    for (const tier of AUDIT_TIERS) {
      expect(isAuditTierId(tier.id)).toBe(true);
    }
  });

  it("rejects anything else", () => {
    expect(isAuditTierId("enterprise")).toBe(false);
    // Withdrawn (OT-99): they promised manual penetration testing.
    expect(isAuditTierId("standard")).toBe(false);
    expect(isAuditTierId("full")).toBe(false);
    expect(isAuditTierId("")).toBe(false);
    expect(isAuditTierId(undefined)).toBe(false);
    expect(isAuditTierId(42)).toBe(false);
  });
});

describe("getAuditTier", () => {
  it("returns the matching tier's name/price/budgetRange", () => {
    expect(getAuditTier("small")).toEqual(
      expect.objectContaining({ name: "Small Website Audit", price: "£300", budgetRange: "under_300" })
    );
  });
});
