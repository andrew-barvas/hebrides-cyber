// Threat Watch catalogue: the pure half (docs/THREAT-WATCH.md §4.1, §5.2).
//
// - The zod schemas every write goes through: the draft a curator edits and
//   the declarative match rules. Rules are JSON, never code: nothing read
//   from the database is evaluated.
// - buildSnapshot(): the immutable version a publish writes to
//   threat_versions. Customers are shown the snapshot, never the draft, so a
//   half-edited threat can't change what they see.
// - publishProblems(): what must be true before a draft can be published.
// - kevDraft(): the draft the 6-hourly KEV run creates for a new KEV entry,
//   with rules built from the same NVD/OSV ranges E-68 uses.
//
// Defensive only: the catalogue holds no exploit, payload or attack detail,
// and a source or guidance link may not point at an exploit archive.
import { z } from "zod";
import type { CveTechRanges, KevAddition, VersionRange } from "../emergingThreats";
import { SAFE_CHECK_KEYS } from "./safeChecks";

export const THREAT_STATUSES = ["draft", "published", "retired"] as const;
export type ThreatStatus = (typeof THREAT_STATUSES)[number];
export const THREAT_SEVERITIES = ["critical", "high", "medium"] as const;
export type ThreatSeverity = (typeof THREAT_SEVERITIES)[number];
export const THREAT_ORIGINS = ["kev_auto", "advisory_auto", "curated"] as const;
export type ThreatOrigin = (typeof THREAT_ORIGINS)[number];
export const GUIDANCE_KINDS = ["fix", "after_patch"] as const;
export const SOURCE_KINDS = ["vendor", "cisa", "ncsc", "nvd", "blog"] as const;
export type SourceKind = (typeof SOURCE_KINDS)[number];

/** Where a rule's evidence comes from (§5.2). Phase 1 stores rules; the engine (phase 2) reads them. */
export const RULE_SOURCES = [
  "web_tech",
  "service",
  "kit_item",
  "agent_software",
  "agent_dotnet_update",
  "agent_java_runtime",
  "agent_http_sys",
  "agent_cpu_feature",
] as const;

/**
 * Non-intrusive checks a threat may name (§5.4): the keys in safeChecks.ts. A
 * key not listed there is refused on write.
 */
export const SAFE_CHECK_ALLOWLIST: readonly string[] = SAFE_CHECK_KEYS;

/** Hosts of exploit archives. A source or guidance link may never point at exploit code (§2.1). */
const EXPLOIT_ARCHIVE_HOSTS = ["exploit-db.com", "packetstormsecurity.com", "0day.today", "sploitus.com", "vulners.com"];

export const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/;
export const THREAT_ID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
export const SLUG_RE = /^[a-z0-9][a-z0-9-]{1,79}$/;
/** Pages and routes that sit beside /dashboard/threats/{slug} and /api/threats/{slug}: a threat with one of these names couldn't be opened. */
export const RESERVED_SLUGS: readonly string[] = ["alert-history", "alert-routes", "assets", "ce-evidence", "coverage", "exposures", "listed", "portfolio", "report", "tags", "trends", "views"];
const BLOG_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,199}$/;
const RULE_ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const KB_RE = /^KB\d{6,8}$/;

/** A real calendar date as YYYY-MM-DD (V8 rolls 2026-02-31 into March, so round-trip it). */
export function isIsoDate(value: string): boolean {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const d = new Date(`${value}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === value;
}

/**
 * A project's own security advisory page on GitHub: `/<owner>/<repo>/security/advisories`
 * or that plus one GHSA id, and nothing deeper. Many vendors (Vite, for one) publish
 * their only advisory there, so refusing it left curators citing only NVD.
 */
const GITHUB_REPO_ADVISORY_RE =
  /^\/[A-Za-z0-9-]+\/[A-Za-z0-9._-]+\/security\/advisories(?:\/GHSA(?:-[23456789cfghjmpqrvwx]{4}){3})?\/?$/i;

/** True when the link points at an exploit archive (or GitHub content that isn't an advisory). */
export function isExploitLink(url: string): boolean {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return false;
  }
  const host = parsed.hostname.toLowerCase();
  if (EXPLOIT_ARCHIVE_HOSTS.some((h) => host === h || host.endsWith(`.${h}`))) return true;
  // GitHub hosts advisories, and also proof-of-concept repositories: only the advisory
  // database and a repository's own advisory pages are allowed.
  if (host === "github.com" || host === "raw.githubusercontent.com" || host === "gist.github.com") {
    if (host !== "github.com") return true;
    return !(parsed.pathname.startsWith("/advisories/") || GITHUB_REPO_ADVISORY_RE.test(parsed.pathname));
  }
  return false;
}

const text = (max: number) => z.string().trim().max(max, `must be ${max} characters or fewer`);
const optionalText = (max: number) =>
  text(max)
    .nullable()
    .optional()
    .transform((v) => (v ? v : null));
const isoDate = z.string().refine(isIsoDate, "must be a date (YYYY-MM-DD)");
const httpsUrl = z
  .string()
  .trim()
  .max(500)
  .refine((u) => {
    try {
      return new URL(u).protocol === "https:";
    } catch {
      return false;
    }
  }, "must be an https:// link")
  .refine((u) => !isExploitLink(u), "must not link to exploit code");

const versionBound = z.string().trim().min(1).max(60);

/** One vulnerable range, as VersionRange in emergingThreats.ts (so versionInRange() reads it as-is). */
export const versionRangeSchema = z
  .object({
    exact: versionBound.optional(),
    startIncluding: versionBound.optional(),
    startExcluding: versionBound.optional(),
    endIncluding: versionBound.optional(),
    endExcluding: versionBound.optional(),
    conditional: z.boolean().optional(),
  })
  .strict()
  .refine((r) => Boolean(r.exact ?? r.startIncluding ?? r.startExcluding ?? r.endIncluding ?? r.endExcluding), "a range needs at least one bound");

const releaseRange = z.object({ gte: versionBound.optional(), lt: versionBound.optional() }).strict().refine((r) => Boolean(r.gte ?? r.lt), "a release range needs gte or lt");
const kbList = z.array(z.string().trim().regex(KB_RE, "must be a KB number like KB5034441")).min(1).max(200);

/** A declarative match rule (§5.2). */
export const matchRuleSchema = z
  .object({
    id: z.string().regex(RULE_ID_RE, "rule id: lowercase letters, digits and hyphens"),
    source: z.enum(RULE_SOURCES),
    product: text(80).min(1),
    applies_if: z
      .object({
        os_family: z.enum(["windows", "linux", "macos"]).optional(),
        iis_installed: z.boolean().optional(),
      })
      .strict()
      .optional(),
    vulnerable_if: z
      .object({
        version_in: z.array(versionRangeSchema).min(1).max(50).optional(),
        release_in: z.array(releaseRange).min(1).max(20).optional(),
        kb_missing_any: kbList.optional(),
        // Phase 2: the product being there is all this source can ever show (an
        // IIS banner never carries the .NET patch level), so presence gives
        // Possibly exposed, never Exposed.
        product_present: z.literal(true).optional(),
      })
      .strict()
      .refine(
        (v) => Boolean(v.version_in ?? v.release_in ?? v.kb_missing_any ?? v.product_present),
        "vulnerable_if needs version_in, release_in, kb_missing_any or product_present"
      ),
    fixed_if: z.object({ kb_present_any: kbList.optional() }).strict().optional(),
    requires: z
      .array(
        z
          .object({
            cpu_feature: z.string().regex(/^[a-z0-9_]{2,32}$/, "cpu_feature: lowercase CPU flag name"),
            unknown_means: z.enum(["possibly", "exposed"]),
          })
          .strict()
      )
      .max(8)
      .optional(),
    verdict_when_vulnerable: z.enum(["exposed", "possibly"]),
    confidence: z.enum(["high", "medium", "low"]),
  })
  .strict();
export type MatchRule = z.infer<typeof matchRuleSchema>;

const guidanceSchema = z.object({ kind: z.enum(GUIDANCE_KINDS), text: text(1000).min(1), linkUrl: httpsUrl.nullable().optional().transform((v) => v ?? null) }).strict();
const sourceSchema = z
  .object({
    kind: z.enum(SOURCE_KINDS),
    url: httpsUrl,
    title: text(200).min(1),
    retrievedAt: isoDate.nullable().optional().transform((v) => v ?? null),
  })
  .strict();

const unique = <T>(items: T[], key: (t: T) => string) => new Set(items.map(key)).size === items.length;

/** What a curator edits, and what every admin write is validated against. */
export const threatDraftSchema = z
  .object({
    slug: z
      .string()
      .trim()
      .regex(SLUG_RE, "slug: 2–80 lowercase letters, digits and hyphens")
      .refine((s) => !RESERVED_SLUGS.includes(s), "slug: that name is used by a page of the site"),
    name: text(120).min(1, "name is required"),
    severity: z.enum(THREAT_SEVERITIES),
    summary: text(2000),
    affectedText: text(2000),
    fixText: text(2000),
    mitigationText: optionalText(2000),
    blogSlug: z
      .string()
      .trim()
      .regex(BLOG_SLUG_RE, "blog slug: lowercase letters, digits and hyphens")
      .nullable()
      .optional()
      .or(z.literal(""))
      .transform((v) => (v ? v : null)),
    disclosedAt: isoDate.nullable().optional().or(z.literal("")).transform((v) => (v ? v : null)),
    cves: z
      .array(z.string().trim().toUpperCase().regex(CVE_ID_RE, "CVE ids look like CVE-2026-12345"))
      .max(20)
      .refine((c) => unique(c, (x) => x), "each CVE once"),
    rules: z
      .array(matchRuleSchema)
      .max(50)
      .refine((r) => unique(r, (x) => x.id), "each rule id once"),
    safeChecks: z
      .array(z.string().refine((k) => SAFE_CHECK_ALLOWLIST.includes(k), "not an allowlisted safe check"))
      .max(20)
      .refine((c) => unique(c, (x) => x), "each safe check once"),
    guidance: z.array(guidanceSchema).max(40),
    sources: z.array(sourceSchema).max(20),
  })
  .strict();
export type ThreatDraft = z.infer<typeof threatDraftSchema>;
export type ThreatDraftInput = z.input<typeof threatDraftSchema>;

/** Why a draft can't be published yet; empty when it can. */
export function publishProblems(draft: ThreatDraft): string[] {
  const out: string[] = [];
  if (!draft.summary) out.push("Write the plain-English summary.");
  if (!draft.affectedText) out.push("Say what is affected, as the vendor advisory does.");
  if (!draft.fixText) out.push("Say what the fix is.");
  if (draft.cves.length === 0) out.push("Add at least one CVE.");
  if (draft.sources.length === 0) out.push("Cite at least one source (the vendor advisory, KEV or NVD).");
  return out;
}

// ---- Snapshots -------------------------------------------------------------------

export const SNAPSHOT_SCHEMA = 1;

export type GuidanceStep = { text: string; linkUrl: string | null };
export type ThreatSource = { kind: SourceKind; url: string; title: string; retrievedAt: string | null };

/** What threat_versions.snapshot holds: everything a customer sees and the engine matches against. */
export type ThreatSnapshot = {
  schema: typeof SNAPSHOT_SCHEMA;
  version: number;
  publishedAt: string;
  changeNote: string | null;
  slug: string;
  name: string;
  severity: ThreatSeverity;
  summary: string;
  affectedText: string;
  fixText: string;
  mitigationText: string | null;
  blogSlug: string | null;
  disclosedAt: string | null;
  cves: string[];
  rules: MatchRule[];
  safeChecks: string[];
  guidance: { fix: GuidanceStep[]; afterPatch: GuidanceStep[] };
  sources: ThreatSource[];
};

function deepFreeze<T>(value: T): T {
  if (value && typeof value === "object") {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

/**
 * The immutable snapshot for one published version. A deep copy (JSON round
 * trip), frozen, so later edits to the draft object can't reach it.
 */
export function buildSnapshot(draft: ThreatDraft, meta: { version: number; publishedAt: string; changeNote?: string | null }): ThreatSnapshot {
  const copy = JSON.parse(JSON.stringify(draft)) as ThreatDraft;
  const step = (g: ThreatDraft["guidance"][number]): GuidanceStep => ({ text: g.text, linkUrl: g.linkUrl });
  return deepFreeze({
    schema: SNAPSHOT_SCHEMA,
    version: meta.version,
    publishedAt: meta.publishedAt,
    changeNote: meta.changeNote?.trim() || null,
    slug: copy.slug,
    name: copy.name,
    severity: copy.severity,
    summary: copy.summary,
    affectedText: copy.affectedText,
    fixText: copy.fixText,
    mitigationText: copy.mitigationText,
    blogSlug: copy.blogSlug,
    disclosedAt: copy.disclosedAt,
    cves: copy.cves,
    rules: copy.rules,
    safeChecks: copy.safeChecks,
    guidance: {
      fix: copy.guidance.filter((g) => g.kind === "fix").map(step),
      afterPatch: copy.guidance.filter((g) => g.kind === "after_patch").map(step),
    },
    sources: copy.sources,
  });
}

/** Reads a stored snapshot defensively: null when it isn't one this code can show. */
export function readSnapshot(value: unknown): ThreatSnapshot | null {
  const s = value as Partial<ThreatSnapshot> | null;
  if (!s || typeof s !== "object" || s.schema !== SNAPSHOT_SCHEMA) return null;
  if (typeof s.slug !== "string" || typeof s.name !== "string" || !Array.isArray(s.cves) || !s.guidance || !Array.isArray(s.sources)) return null;
  return s as ThreatSnapshot;
}

// ---- KEV auto-drafts --------------------------------------------------------------

export const kevDraftSlug = (cveId: string) => `kev-${cveId.toLowerCase()}`;

const ruleIdFor = (tech: string) =>
  `web-${tech
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 59) || "tech"}`;

/**
 * One web_tech rule per technology the CVE's NVD/OSV ranges cover (the same
 * ranges E-68 matches with). A conditional range keeps its flag. Medium
 * confidence: a curator confirms the ranges before publishing.
 */
export function rulesFromRanges(ranges: CveTechRanges | null): MatchRule[] {
  if (!ranges) return [];
  const rules: MatchRule[] = [];
  const seen = new Set<string>();
  for (const [tech, list] of ranges.byTech) {
    const id = ruleIdFor(tech);
    if (seen.has(id)) continue;
    const versionIn = list
      .map((r: VersionRange) => {
        const bounds: Omit<VersionRange, "source"> = {};
        for (const k of ["exact", "startIncluding", "startExcluding", "endIncluding", "endExcluding"] as const) if (r[k] !== undefined) bounds[k] = r[k];
        if (r.conditional) bounds.conditional = true;
        return bounds;
      })
      .filter((b) => b.exact ?? b.startIncluding ?? b.startExcluding ?? b.endIncluding ?? b.endExcluding);
    if (versionIn.length === 0) continue;
    const parsed = matchRuleSchema.safeParse({
      id,
      source: "web_tech",
      product: tech.slice(0, 80),
      vulnerable_if: { version_in: versionIn.slice(0, 50) },
      verdict_when_vulnerable: "exposed",
      confidence: "medium",
    });
    if (!parsed.success) continue;
    seen.add(id);
    rules.push(parsed.data);
  }
  return rules;
}

export type KevDraft = {
  threat: { slug: string; name: string; severity: ThreatSeverity; affected_text: string; disclosed_at: null; origin: "kev_auto"; status: "draft" };
  cve: { cve_id: string; kev_date_added: string; kev_ransomware: boolean };
  rules: MatchRule[];
  source: { kind: "cisa"; url: string; title: string; retrieved_at: string };
};

/** The draft a new KEV entry becomes. Summary and fix are left for the curator to write. */
export function kevDraft(addition: KevAddition, ranges: CveTechRanges | null, today: string): KevDraft {
  const product = [addition.vendorProject, addition.product].filter(Boolean).join(" ");
  const name = (addition.vulnerabilityName ?? `${addition.cveId}${product ? ` in ${product}` : ""}`).slice(0, 120);
  return {
    threat: {
      slug: kevDraftSlug(addition.cveId),
      name,
      // KEV means exploited now; known ransomware use is the top of that.
      severity: addition.ransomware ? "critical" : "high",
      affected_text: product ? `${product} (from the CISA KEV entry; check the vendor advisory for versions).` : "",
      disclosed_at: null,
      origin: "kev_auto",
      status: "draft",
    },
    cve: { cve_id: addition.cveId, kev_date_added: addition.dateAdded, kev_ransomware: addition.ransomware },
    rules: rulesFromRanges(ranges),
    source: {
      kind: "cisa",
      url: `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=${addition.cveId}`,
      title: `CISA Known Exploited Vulnerabilities: ${addition.cveId}`,
      retrieved_at: today,
    },
  };
}
