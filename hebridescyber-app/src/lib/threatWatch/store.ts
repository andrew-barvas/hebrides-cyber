// Threat Watch catalogue: reads and writes (migration 090). Service-role
// only: the admin routes and the scheduled job call these.
//
// Curators edit the draft rows. publishThreat() snapshots the draft into an
// immutable threat_versions row and moves threats.current_version on, with
// an optimistic check so two publishes can't both claim the same version.
// Audit verbs (§9): threat.drafted, threat.published (first version),
// threat.updated (each later version), threat.retired. Audit is best-effort
// and never gates the action (rule 22).
import type { SupabaseClient } from "@supabase/supabase-js";
import { logAuditEvent } from "../audit";
import { isMissingSchemaError } from "../dbErrors";
import { sourceName, summariseFacts } from "./advisoryFacts";
import { loadListFacts, type ListFact } from "./advisoryFactsStore";
import { enqueueEvalJobs } from "./queue";
import {
  buildSnapshot,
  matchRuleSchema,
  publishProblems,
  type ThreatDraft,
  type ThreatOrigin,
  type ThreatSeverity,
  type ThreatSnapshot,
  type ThreatStatus,
} from "./catalogue";

export const NOT_MIGRATED = "Migration 090 (threat catalogue) hasn't been applied yet.";

export const THREAT_COLUMNS =
  "id, slug, name, status, severity, summary, affected_text, fix_text, mitigation_text, blog_slug, disclosed_at, published_at, retired_at, current_version, origin, created_by, created_at, updated_at";

export type ThreatRow = {
  id: string;
  slug: string;
  name: string;
  status: ThreatStatus;
  severity: ThreatSeverity;
  summary: string;
  affected_text: string;
  fix_text: string;
  mitigation_text: string | null;
  blog_slug: string | null;
  disclosed_at: string | null;
  published_at: string | null;
  retired_at: string | null;
  current_version: number;
  origin: ThreatOrigin;
  created_by: string | null;
  created_at: string;
  updated_at: string;
};

export type ThreatCveRow = {
  cve_id: string;
  kev_date_added: string | null;
  kev_ransomware: boolean | null;
  epss: number | null;
  epss_percentile: number | null;
  public_exploit_seen_at: string | null;
  intel_refreshed_at: string | null;
};
export const CVE_COLUMNS = "cve_id, kev_date_added, kev_ransomware, epss, epss_percentile, public_exploit_seen_at, intel_refreshed_at";

export type VersionRow = { version: number; published_at: string; change_note: string | null; published_by: string | null };

export type Children = {
  cves: ThreatCveRow[];
  rules: Array<{ rule: unknown; position: number }>;
  safeChecks: Array<{ check_key: string; position: number }>;
  guidance: Array<{ kind: "fix" | "after_patch"; position: number; text: string; link_url: string | null }>;
  sources: Array<{ kind: ThreatDraft["sources"][number]["kind"]; url: string; title: string; retrieved_at: string | null }>;
};

export type Fail = { ok: false; status: number; error: string };
export type Result<T> = ({ ok: true } & T) | Fail;
const fail = (status: number, error: string): Fail => ({ ok: false, status, error });
const dbFail = (error: { code?: string; message: string }, conflict?: string): Fail => {
  if (isMissingSchemaError(error)) return fail(503, NOT_MIGRATED);
  if (error.code === "23505" && conflict) return fail(409, conflict);
  return fail(500, error.message);
};

/** Pure: the editable draft from the stored rows. A stored rule that no longer validates is dropped, never trusted. */
export function draftFromRows(row: ThreatRow, c: Children): ThreatDraft {
  const byPos = <T extends { position: number }>(xs: T[]) => [...xs].sort((a, b) => a.position - b.position);
  return {
    slug: row.slug,
    name: row.name,
    severity: row.severity,
    summary: row.summary ?? "",
    affectedText: row.affected_text ?? "",
    fixText: row.fix_text ?? "",
    mitigationText: row.mitigation_text,
    blogSlug: row.blog_slug,
    disclosedAt: row.disclosed_at,
    cves: c.cves.map((x) => x.cve_id),
    rules: byPos(c.rules).flatMap((r) => {
      const parsed = matchRuleSchema.safeParse(r.rule);
      return parsed.success ? [parsed.data] : [];
    }),
    safeChecks: byPos(c.safeChecks).map((s) => s.check_key),
    guidance: byPos(c.guidance).map((g) => ({ kind: g.kind, text: g.text, linkUrl: g.link_url })),
    sources: c.sources.map((s) => ({ kind: s.kind, url: s.url, title: s.title, retrievedAt: s.retrieved_at })),
  };
}

export type LoadedThreat = { row: ThreatRow; draft: ThreatDraft; cves: ThreatCveRow[]; versions: VersionRow[] };

export async function loadThreatForAdmin(supabase: SupabaseClient, id: string): Promise<Result<LoadedThreat>> {
  const { data: row, error } = await supabase.from("threats").select(THREAT_COLUMNS).eq("id", id).maybeSingle();
  if (error) return dbFail(error);
  if (!row) return fail(404, "Threat not found");
  const [cves, rules, checks, guidance, sources, versions] = await Promise.all([
    supabase.from("threat_cves").select(CVE_COLUMNS).eq("threat_id", id).order("cve_id", { ascending: true }),
    supabase.from("threat_match_rules").select("rule, position").eq("threat_id", id),
    supabase.from("threat_safe_checks").select("check_key, position").eq("threat_id", id),
    supabase.from("threat_guidance").select("kind, position, text, link_url").eq("threat_id", id),
    supabase.from("threat_sources").select("kind, url, title, retrieved_at").eq("threat_id", id).order("created_at", { ascending: true }),
    supabase.from("threat_versions").select("version, published_at, change_note, published_by").eq("threat_id", id).order("version", { ascending: false }),
  ]);
  const failed = cves.error ?? rules.error ?? checks.error ?? guidance.error ?? sources.error ?? versions.error;
  if (failed) return dbFail(failed);
  const children: Children = {
    cves: (cves.data ?? []) as ThreatCveRow[],
    rules: (rules.data ?? []) as Children["rules"],
    safeChecks: (checks.data ?? []) as Children["safeChecks"],
    guidance: (guidance.data ?? []) as Children["guidance"],
    sources: (sources.data ?? []) as Children["sources"],
  };
  const threat = row as ThreatRow;
  return { ok: true, row: threat, draft: draftFromRows(threat, children), cves: children.cves, versions: (versions.data ?? []) as VersionRow[] };
}

export type ThreatListItem = Pick<ThreatRow, "id" | "slug" | "name" | "status" | "severity" | "origin" | "current_version" | "published_at" | "retired_at" | "updated_at" | "created_at"> & {
  cves: string[];
  kevDateAdded: string | null;
  /** Who it comes from: "Microsoft", "CISA"… each once. */
  sources: string[];
  /** Highest vendor CVSS score, when an advisory gave one (§20.10). */
  score: number | null;
  /** CISA lists it, or a vendor or the NCSC says it is exploited. */
  exploited: boolean;
};

/** Pure: drafts first (newest KEV entry first), then published (newest first), then retired. */
export function sortForAdmin(items: ThreatListItem[]): ThreatListItem[] {
  const rank: Record<ThreatStatus, number> = { draft: 0, published: 1, retired: 2 };
  const key = (t: ThreatListItem) => (t.status === "draft" ? t.kevDateAdded ?? t.created_at.slice(0, 10) : t.status === "published" ? t.published_at ?? "" : t.retired_at ?? "");
  return [...items].sort((a, b) => rank[a.status] - rank[b.status] || key(b).localeCompare(key(a)) || a.slug.localeCompare(b.slug));
}

/** factsNote says why the vendor scores are missing, when they couldn't be read. */
export async function listThreatsForAdmin(supabase: SupabaseClient): Promise<Result<{ threats: ThreatListItem[]; factsNote: string | null }>> {
  const { data, error } = await supabase
    .from("threats")
    .select("id, slug, name, status, severity, origin, current_version, published_at, retired_at, updated_at, created_at, threat_cves(cve_id, kev_date_added), threat_sources(kind, url)")
    .order("updated_at", { ascending: false })
    .limit(500);
  if (error) return dbFail(error);
  type Row = Omit<ThreatListItem, "cves" | "kevDateAdded" | "sources" | "score" | "exploited"> & {
    threat_cves: Array<{ cve_id: string; kev_date_added: string | null }> | null;
    threat_sources: Array<{ kind: string; url: string }> | null;
  };
  const rows = (data ?? []) as unknown as Row[];
  const facts = await loadListFacts(
    supabase,
    rows.flatMap((r) => (r.threat_cves ?? []).map((c) => c.cve_id))
  );
  const byCve = new Map<string, ListFact[]>();
  for (const f of facts.rows) byCve.set(f.cve_id, [...(byCve.get(f.cve_id) ?? []), f]);
  const items = rows.map(({ threat_cves, threat_sources, ...t }) => {
    const cves = threat_cves ?? [];
    const kevDateAdded = cves.map((c) => c.kev_date_added).filter((d): d is string => Boolean(d)).sort().at(-1) ?? null;
    return {
      ...t,
      cves: cves.map((c) => c.cve_id).sort(),
      kevDateAdded,
      sources: [...new Set((threat_sources ?? []).map(sourceName))].sort(),
      ...summariseFacts(cves.flatMap((c) => byCve.get(c.cve_id) ?? []), kevDateAdded),
    };
  });
  return { ok: true, threats: sortForAdmin(items), factsNote: facts.note };
}

function threatFields(draft: ThreatDraft) {
  return {
    slug: draft.slug,
    name: draft.name,
    severity: draft.severity,
    summary: draft.summary,
    affected_text: draft.affectedText,
    fix_text: draft.fixText,
    mitigation_text: draft.mitigationText,
    blog_slug: draft.blogSlug,
    disclosed_at: draft.disclosedAt,
  };
}

/**
 * Replaces the draft's child rows. CVE rows are kept where the CVE is still
 * listed, so the intel the job refreshed isn't thrown away on every save.
 */
async function writeChildren(supabase: SupabaseClient, id: string, draft: ThreatDraft): Promise<Fail | null> {
  const { data: existing, error: readError } = await supabase.from("threat_cves").select("cve_id").eq("threat_id", id);
  if (readError) return dbFail(readError);
  const have = new Set(((existing ?? []) as Array<{ cve_id: string }>).map((c) => c.cve_id));
  const removed = [...have].filter((c) => !draft.cves.includes(c));
  if (removed.length > 0) {
    const { error } = await supabase.from("threat_cves").delete().eq("threat_id", id).in("cve_id", removed);
    if (error) return dbFail(error);
  }
  const added = draft.cves.filter((c) => !have.has(c));
  if (added.length > 0) {
    const { error } = await supabase.from("threat_cves").insert(added.map((cve_id) => ({ threat_id: id, cve_id })));
    if (error) return dbFail(error);
  }

  const replace = async (table: string, rows: Record<string, unknown>[]): Promise<Fail | null> => {
    const { error: delError } = await supabase.from(table).delete().eq("threat_id", id);
    if (delError) return dbFail(delError);
    if (rows.length === 0) return null;
    const { error } = await supabase.from(table).insert(rows);
    return error ? dbFail(error) : null;
  };
  return (
    (await replace("threat_match_rules", draft.rules.map((rule, position) => ({ threat_id: id, rule, position })))) ??
    (await replace("threat_safe_checks", draft.safeChecks.map((check_key, position) => ({ threat_id: id, check_key, position })))) ??
    (await replace(
      "threat_guidance",
      draft.guidance.map((g, position) => ({ threat_id: id, kind: g.kind, position, text: g.text, link_url: g.linkUrl }))
    )) ??
    (await replace(
      "threat_sources",
      draft.sources.map((s) => ({ threat_id: id, kind: s.kind, url: s.url, title: s.title, retrieved_at: s.retrievedAt }))
    ))
  );
}

const SLUG_TAKEN = "Another threat already uses that slug.";

/** A new curated draft. Audited as threat.drafted. */
export async function createDraft(
  supabase: SupabaseClient,
  draft: ThreatDraft,
  actorId: string | null,
  opts: { origin?: ThreatOrigin; source?: string } = {}
): Promise<Result<{ id: string }>> {
  const { data, error } = await supabase
    .from("threats")
    .insert({ ...threatFields(draft), status: "draft", origin: opts.origin ?? "curated", created_by: actorId })
    .select("id")
    .single();
  if (error) return dbFail(error, SLUG_TAKEN);
  const id = (data as { id: string }).id;
  const childFail = await writeChildren(supabase, id, draft);
  if (childFail) return childFail;
  await logAuditEvent(supabase, {
    actorId,
    ownerId: null,
    action: "threat.drafted",
    resourceType: "threat",
    resourceId: id,
    metadata: { slug: draft.slug, cves: draft.cves, source: opts.source ?? "admin" },
  });
  return { ok: true, id };
}

const SLUG_FIXED = "The slug can't change once a threat has been published: it is the address of its public page, which the daily brief and the RSS feed link to.";

/**
 * Saves the draft rows. Customers keep seeing the last published snapshot until the next publish.
 * The slug is the exception: it is read from the threat itself, so it is fixed at the first publish.
 */
export async function saveDraft(supabase: SupabaseClient, id: string, draft: ThreatDraft): Promise<Result<{ id: string }>> {
  const { data: current, error: readError } = await supabase.from("threats").select("slug, current_version").eq("id", id).maybeSingle();
  if (readError) return dbFail(readError);
  if (!current) return fail(404, "Threat not found");
  const { slug, current_version } = current as { slug: string; current_version: number };
  if (current_version > 0 && slug !== draft.slug) return fail(409, SLUG_FIXED);
  const { data, error } = await supabase
    .from("threats")
    .update({ ...threatFields(draft), updated_at: new Date().toISOString() })
    .eq("id", id)
    .select("id")
    .maybeSingle();
  if (error) return dbFail(error, SLUG_TAKEN);
  if (!data) return fail(404, "Threat not found");
  const childFail = await writeChildren(supabase, id, draft);
  return childFail ?? { ok: true, id };
}

/**
 * Publishes the current draft as the next version: an immutable snapshot row,
 * then the threat moves to it. If another publish got there first, the
 * version insert (unique per threat) or the guarded update fails and this
 * answers 409 without changing anything else.
 */
export async function publishThreat(
  supabase: SupabaseClient,
  id: string,
  actorId: string | null,
  changeNote: string | null,
  opts: { now?: Date; source?: string } = {}
): Promise<Result<{ version: number; snapshot: ThreatSnapshot }>> {
  const loaded = await loadThreatForAdmin(supabase, id);
  if (!loaded.ok) return loaded;
  const { row, draft } = loaded;
  const problems = publishProblems(draft);
  if (problems.length > 0) return fail(400, `Not ready to publish: ${problems.join(" ")}`);

  const now = (opts.now ?? new Date()).toISOString();
  const version = row.current_version + 1;
  const snapshot = buildSnapshot(draft, { version, publishedAt: now, changeNote });
  const { error: insertError } = await supabase
    .from("threat_versions")
    .insert({ threat_id: id, version, snapshot, published_by: actorId, published_at: now, change_note: snapshot.changeNote });
  if (insertError) return dbFail(insertError, "Someone else published this threat a moment ago. Reload and try again.");

  const { data: moved, error: updateError } = await supabase
    .from("threats")
    .update({ status: "published", current_version: version, published_at: row.published_at ?? now, retired_at: null, updated_at: now })
    .eq("id", id)
    .eq("current_version", row.current_version)
    .select("id");
  if (updateError) return dbFail(updateError);
  if (!moved || (moved as unknown[]).length === 0) return fail(409, "Someone else published this threat a moment ago. Reload and try again.");

  await logAuditEvent(supabase, {
    actorId,
    ownerId: null,
    action: row.current_version === 0 ? "threat.published" : "threat.updated",
    resourceType: "threat",
    resourceId: id,
    metadata: { slug: draft.slug, version, change_note: snapshot.changeNote, ...(opts.source ? { source: opts.source } : {}) },
  });
  // Re-evaluate every account against the new version (§4.1, §10.1). Best
  // effort: the engine run's catch-up also finds versions published since its
  // last success, so a failed enqueue only delays it to the next run.
  try {
    await enqueueEvalJobs(supabase, [{ kind: "threat_version", threatId: id, catalogueVersion: version }]);
  } catch {
    // see above
  }
  return { ok: true, version, snapshot };
}

/** Takes a published threat off the board. Its versions stay; publishing again brings it back. */
export async function retireThreat(supabase: SupabaseClient, id: string, actorId: string | null, reason: string | null, now = new Date()): Promise<Result<{ id: string }>> {
  const { data, error } = await supabase
    .from("threats")
    .update({ status: "retired", retired_at: now.toISOString(), updated_at: now.toISOString() })
    .eq("id", id)
    .eq("status", "published")
    .select("id, slug, current_version")
    .maybeSingle();
  if (error) return dbFail(error);
  if (!data) return fail(409, "Only a published threat can be retired.");
  const r = data as { slug: string; current_version: number };
  await logAuditEvent(supabase, {
    actorId,
    ownerId: null,
    action: "threat.retired",
    resourceType: "threat",
    resourceId: id,
    metadata: { slug: r.slug, version: r.current_version, reason },
  });
  return { ok: true, id };
}
