import { describe, expect, it } from "vitest";
import { threatDraftSchema } from "./catalogue";
import { EMPTY_FORM, draftFromForm, formFromDraft } from "./editorText";
import { STARTER_THREATS } from "./starters";

describe("editor text <-> draft", () => {
  it("round-trips every starter threat", () => {
    for (const s of STARTER_THREATS) {
      const draft = threatDraftSchema.parse(s.draft);
      const back = draftFromForm(formFromDraft(draft));
      expect(back.ok && threatDraftSchema.parse(back.draft)).toEqual(draft);
    }
  });

  it("parses steps with optional links, sources and CVEs line by line", () => {
    const out = draftFromForm({
      ...EMPTY_FORM,
      slug: " x-threat ",
      name: "X",
      cves: "cve-2026-12345\n\n",
      fixSteps: "Install it | https://vendor.test/a\nRestart | not a link",
      afterPatch: "Check logs",
      sources: "vendor | https://vendor.test/a | Advisory\nnvd | https://nvd.nist.gov/x | NVD | 2026-12-14",
    });
    expect(out.ok && out.draft).toMatchObject({
      slug: "x-threat",
      cves: ["CVE-2026-12345"],
      mitigationText: null,
      blogSlug: null,
      disclosedAt: null,
      guidance: [
        { kind: "fix", text: "Install it", linkUrl: "https://vendor.test/a" },
        { kind: "fix", text: "Restart | not a link", linkUrl: null },
        { kind: "after_patch", text: "Check logs", linkUrl: null },
      ],
      sources: [
        { kind: "vendor", url: "https://vendor.test/a", title: "Advisory", retrievedAt: null },
        { kind: "nvd", url: "https://nvd.nist.gov/x", title: "NVD", retrievedAt: "2026-12-14" },
      ],
    });
  });

  it("explains bad rules JSON and short source lines", () => {
    expect(draftFromForm({ ...EMPTY_FORM, rules: "{" })).toEqual({ ok: false, error: "Match rules must be a JSON array." });
    expect(draftFromForm({ ...EMPTY_FORM, rules: "{}" })).toEqual({ ok: false, error: "Match rules must be a JSON array." });
    expect(draftFromForm({ ...EMPTY_FORM, rules: "" })).toMatchObject({ ok: true });
    expect(draftFromForm({ ...EMPTY_FORM, sources: "vendor | https://x.test" })).toMatchObject({ ok: false, error: expect.stringContaining("Source line 1") });
  });
});
