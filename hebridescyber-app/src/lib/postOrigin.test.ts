import { describe, expect, it } from "vitest";
import { dailyBriefSlug } from "./newsletter";
import { originLine } from "./postOrigin";

describe("how a post says it was made", () => {
  it("says AI drafted it only when it did, and that it didn't only when we know", () => {
    const slug = dailyBriefSlug("2026-12-31");
    expect(originLine({ slug, made_by: "ai" })).toMatch(/^Drafted by AI/);
    expect(originLine({ slug, made_by: "template" })).toContain("No AI wrote it");
    expect(originLine({ slug, made_by: null })).toBe("Put together automatically from the sources it names.");
    expect(originLine({ slug: "week-of-2026-12-28" })).toBe("Put together automatically from the sources it names.");
  });

  it("puts nothing on a post a person wrote", () => {
    expect(originLine({ slug: "week-of-reckoning", made_by: null })).toBeNull();
  });
});
