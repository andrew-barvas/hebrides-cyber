import { describe, expect, it } from "vitest";
import { affectsYou, ASSET_KIND_LABELS, ASSET_KINDS, CONFIDENCE_LABELS, CONFIDENCES, confidenceText, isReason, NOT_SEEN_CAVEAT, nextStepText, REASONS, reasonText, SOURCE_ASSET_KIND, VERDICT_LABELS, VERDICTS, type Reason } from "./reasons";
import { RULE_SOURCES } from "./catalogue";

describe("reasons", () => {
  it("every reason belongs to a verdict and has words", () => {
    for (const reason of Object.keys(REASONS) as Reason[]) {
      expect(VERDICTS).toContain(REASONS[reason]);
      const bare = reasonText(reason);
      const full = reasonText(reason, { product: "IIS", version: "10.0", packagedBy: "Ubuntu", kb: "KB5042222", feature: "avx512vbmi", note: "the scan failed" });
      expect(bare.length).toBeGreaterThan(20);
      expect(full.length).toBeGreaterThan(20);
      // Plain words, no internal names.
      expect(full).not.toMatch(/[a-z]+_[a-z]+/);
    }
  });

  it("every Couldn't check reason says so, and every Not seen one is hedged", () => {
    for (const reason of Object.keys(REASONS) as Reason[]) {
      if (REASONS[reason] === "error") expect(reasonText(reason)).toMatch(/^Couldn't check/);
      if (reason === "not_seen" || reason === "not_applicable") expect(reasonText(reason)).toContain(NOT_SEEN_CAVEAT);
    }
  });

  it("explains IIS without a version the way the acceptance test asks", () => {
    expect(reasonText("version_unknown", { product: "IIS" }, true)).toBe("We can see IIS, but not which version or update it has. Install the device agent on this machine, or check the version yourself.");
    expect(reasonText("version_unknown", { product: "IIS" }, false)).toBe("We can see IIS, but not which version or update it has. Check the version on this machine.");
    expect(reasonText("patch_level_unknown", { product: "IIS" }, true)).toContain("Install the device agent on this server to find out.");
    expect(reasonText("patch_level_unknown", { product: "IIS" }, false)).toContain("Check the installed updates on this server.");
    expect(reasonText("patch_level_unknown", { product: "IIS" })).toContain("That can't be seen from outside.");
    expect(reasonText("version_in_range", { product: "Apache", version: "2.4.58" })).toBe("Exposed: we saw Apache 2.4.58, a version the fix doesn't cover.");
    expect(reasonText("version_in_range")).toBe("Exposed: we saw the affected software, a version the fix doesn't cover.");
  });

  it("every exposed, possible or unchecked verdict says what to do next, and Not seen asks for nothing", () => {
    // These say it in the reason itself, so a second sentence would repeat it.
    const inTheReason = ["version_unknown", "distro_packaged", "patch_level_unknown", "condition_unknown", "condition_not_met_now"];
    for (const reason of Object.keys(REASONS) as Reason[]) {
      const step = nextStepText(reason);
      if (REASONS[reason] === "not_seen" || inTheReason.includes(reason)) expect(step, reason).toBeNull();
      else expect(step, reason).toMatch(/^[A-Z].{20,}\.$/);
    }
    expect(nextStepText("version_in_range", "kit_item")).toContain("update the version you've listed");
    for (const reason of inTheReason as Reason[]) expect(reasonText(reason), reason).toMatch(/[Cc]heck|Update it/);
  });

  it("isReason", () => {
    expect(isReason("kb_missing")).toBe(true);
    expect(isReason("toString")).toBe(false);
    expect(isReason(3)).toBe(false);
  });

  it("labels and sources line up", () => {
    for (const v of VERDICTS) expect(VERDICT_LABELS[v]).toBeTruthy();
    for (const c of CONFIDENCES) expect(CONFIDENCE_LABELS[c]).toBeTruthy();
    for (const k of ASSET_KINDS) expect(ASSET_KIND_LABELS[k]).toBeTruthy();
    expect(Object.keys(SOURCE_ASSET_KIND).sort()).toEqual([...RULE_SOURCES].sort());
    expect(VERDICT_LABELS.error).toBe("Couldn't check");
  });

  it("confidenceText says where the confidence came from", () => {
    expect(confidenceText("high", "agent")).toContain("device agent");
    expect(confidenceText("low", "kit")).toBe("You listed this kit without a version.");
    expect(confidenceText("medium", "kit")).toBe("From the version you entered for this kit.");
    expect(confidenceText("low", "service")).toBe("Only the product name was visible in the service's banner.");
    expect(confidenceText("medium", "web")).toContain("website's response");
  });

  it("affectsYou", () => {
    expect(affectsYou({ yourStatus: { exposed: 0, possibly: 1 } })).toBe(true);
    expect(affectsYou({ yourStatus: { exposed: 0, possibly: 0 } })).toBe(false);
    expect(affectsYou({ yourStatus: null })).toBe(false);
    expect(affectsYou({})).toBe(false);
  });
});
