// The admin threat editor's text fields <-> a draft (pure, so it is tested
// without a browser). Lists are one item per line:
//   CVEs         CVE-2026-12345
//   steps        Install the update | https://vendor.example/advisory   (link optional)
//   sources      vendor | https://vendor.example/advisory | Title | 2026-12-14   (date optional)
//   safe checks  one allowlisted key per line
//   rules        a JSON array of match rules (§5.2)
// The server validates the result with threatDraftSchema; this only shapes it.
import type { ThreatDraft, ThreatDraftInput, ThreatSeverity } from "./catalogue";

export type EditorForm = {
  slug: string;
  name: string;
  severity: ThreatSeverity;
  summary: string;
  affectedText: string;
  fixText: string;
  mitigationText: string;
  blogSlug: string;
  disclosedAt: string;
  cves: string;
  fixSteps: string;
  afterPatch: string;
  sources: string;
  rules: string;
  safeChecks: string;
};

export const EMPTY_FORM: EditorForm = {
  slug: "",
  name: "",
  severity: "high",
  summary: "",
  affectedText: "",
  fixText: "",
  mitigationText: "",
  blogSlug: "",
  disclosedAt: "",
  cves: "",
  fixSteps: "",
  afterPatch: "",
  sources: "",
  rules: "[]",
  safeChecks: "",
};

const lines = (text: string) =>
  text
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);

const step = (g: { text: string; linkUrl: string | null }) => (g.linkUrl ? `${g.text} | ${g.linkUrl}` : g.text);

export function formFromDraft(d: ThreatDraft): EditorForm {
  return {
    slug: d.slug,
    name: d.name,
    severity: d.severity,
    summary: d.summary,
    affectedText: d.affectedText,
    fixText: d.fixText,
    mitigationText: d.mitigationText ?? "",
    blogSlug: d.blogSlug ?? "",
    disclosedAt: d.disclosedAt ?? "",
    cves: d.cves.join("\n"),
    fixSteps: d.guidance.filter((g) => g.kind === "fix").map(step).join("\n"),
    afterPatch: d.guidance.filter((g) => g.kind === "after_patch").map(step).join("\n"),
    sources: d.sources.map((s) => [s.kind, s.url, s.title, s.retrievedAt].filter(Boolean).join(" | ")).join("\n"),
    rules: JSON.stringify(d.rules, null, 2),
    safeChecks: d.safeChecks.join("\n"),
  };
}

/** "text | https://…" → text and link; a line whose last part isn't a link is all text. */
function parseStep(line: string): { text: string; linkUrl: string | null } {
  const at = line.lastIndexOf("|");
  if (at > 0) {
    const tail = line.slice(at + 1).trim();
    if (/^https?:\/\//i.test(tail)) return { text: line.slice(0, at).trim(), linkUrl: tail };
  }
  return { text: line, linkUrl: null };
}

export type FormResult = { ok: true; draft: ThreatDraftInput } | { ok: false; error: string };

export function draftFromForm(f: EditorForm): FormResult {
  let rules: unknown;
  try {
    rules = JSON.parse(f.rules.trim() || "[]");
  } catch {
    return { ok: false, error: "Match rules must be a JSON array." };
  }
  if (!Array.isArray(rules)) return { ok: false, error: "Match rules must be a JSON array." };

  const sources: ThreatDraftInput["sources"] = [];
  for (const [i, line] of lines(f.sources).entries()) {
    const parts = line.split("|").map((p) => p.trim());
    if (parts.length < 3) return { ok: false, error: `Source line ${i + 1}: use "kind | https://link | title | date (optional)".` };
    const [kind, url, title, retrievedAt] = parts;
    sources.push({ kind: kind as ThreatDraftInput["sources"][number]["kind"], url, title, retrievedAt: retrievedAt || null });
  }

  return {
    ok: true,
    draft: {
      slug: f.slug.trim(),
      name: f.name.trim(),
      severity: f.severity,
      summary: f.summary.trim(),
      affectedText: f.affectedText.trim(),
      fixText: f.fixText.trim(),
      mitigationText: f.mitigationText.trim() || null,
      blogSlug: f.blogSlug.trim() || null,
      disclosedAt: f.disclosedAt.trim() || null,
      cves: lines(f.cves).map((c) => c.toUpperCase()),
      rules: rules as ThreatDraftInput["rules"],
      safeChecks: lines(f.safeChecks),
      guidance: [
        ...lines(f.fixSteps).map((l) => ({ kind: "fix" as const, ...parseStep(l) })),
        ...lines(f.afterPatch).map((l) => ({ kind: "after_patch" as const, ...parseStep(l) })),
      ],
      sources,
    },
  };
}
