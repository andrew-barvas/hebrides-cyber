// Writes threat_exposures.priority and priority_reason (docs/THREAT-WATCH.md
// §3.8, migration 101). One function for every writer: the engine, for the
// whole account at the end of each evaluation, and the routes that change an
// input (a mitigation, an asset's criticality or environment, a risk
// decision), for the rows they touched.
//
// Only rows whose score or words changed are written. A new priority isn't a
// change to the exposure: last_changed_at stays and no event is logged.
// If any input can't be read nothing is written: the old score stands rather
// than a new one worked out from defaults.
import type { SupabaseClient } from "@supabase/supabase-js";
import { effectiveInternetFacing } from "../assetRegister/internetFacing";
import { isMissingSchemaError } from "../dbErrors";
import { DEFAULT_TARGET_CONTEXT, loadTargetContexts, type Criticality, type Environment, type TargetContext } from "../estatePriority";
import { readSnapshot } from "./catalogue";
import { PAGE_ROWS, readAllById } from "../pagedRead";
import { readForThreats, readPublishedThreats } from "./catalogueReads";
import { threatPriority } from "./priority";
import type { AssetKind, Confidence, Verdict } from "./reasons";
import type { ExposureStatus } from "./transitions";

export type PriorityRefresh = { ok: true; changed: number; /** The migration isn't applied yet. */ skipped?: boolean } | { ok: false; error: string };

/** "web_host|www.example.com": the register asset a Threat Watch asset takes its context from. A service takes its website's. */
export const registerRef = (kind: AssetKind, key: string): { kind: AssetKind; key: string } => (kind === "service" ? { kind: "web_host", key: key.replace(/:\d+\/[a-z]+$/, "") } : { kind, key });

type SetContext = Pick<TargetContext, "criticality" | "environment">;
/** Websites as "fix this first" ranks them; devices and kit straight from the register. */
const contextOf = (contexts: ReadonlyMap<string, TargetContext>, kind: AssetKind, key: string, r: SetContext | undefined): SetContext => {
  const own = r ? { criticality: r.criticality, environment: r.environment } : DEFAULT_TARGET_CONTEXT;
  return kind === "web_host" ? (contexts.get(key) ?? own) : own;
};

/** Which of an account's assets are marked high importance. Throws when that can't be read. */
export async function readImportantAssets(supabase: SupabaseClient, ownerId: string): Promise<(kind: AssetKind, key: string) => boolean> {
  const [register, targets] = await Promise.all([
    readAllById<{ id: string; kind: AssetKind; asset_key: string } & SetContext>((after) => {
      let q = supabase.from("assets").select("id, kind, asset_key, criticality, environment").eq("owner", ownerId);
      if (after) q = q.gt("id", after);
      return q.order("id", { ascending: true }).limit(PAGE_ROWS);
    }),
    loadTargetContexts(supabase, ownerId),
  ]);
  if (!register.ok || !targets.complete) throw new Error(`Could not read how important assets are${register.ok ? "" : `: ${register.error.message}`}`);
  const byRef = new Map(register.rows.map((a) => [`${a.kind}|${a.asset_key}`, a]));
  return (kind, key) => {
    const ref = registerRef(kind, key);
    return contextOf(targets.contexts, ref.kind, ref.key, byRef.get(`${ref.kind}|${ref.key}`)).criticality === "high";
  };
}

type ThreatInputs = { severity: "critical" | "high" | "medium"; knownExploited: boolean; ransomware: boolean; epss: number | null };

/** Severity from the published version, KEV and EPSS live, for the CVEs that version lists. */
export async function loadThreatInputs(supabase: SupabaseClient): Promise<Map<string, ThreatInputs>> {
  const threats = await readPublishedThreats(supabase);
  const out = new Map<string, ThreatInputs>();
  if (threats.length === 0) return out;
  const ids = threats.map((t) => t.id);
  type Intel = { id: string; threat_id: string; cve_id: string; kev_date_added: string | null; kev_ransomware: boolean | null; epss: number | string | null };
  const [versions, cves] = await Promise.all([
    readForThreats<{ id: string; threat_id: string; version: number; snapshot: unknown }>(supabase, "threat_versions", "id, threat_id, version, snapshot", ids),
    readForThreats<Intel>(supabase, "threat_cves", "id, threat_id, cve_id, kev_date_added, kev_ransomware, epss", ids),
  ]);
  if (!versions.ok) throw new Error(`Could not load threat details: ${versions.error.message}`);
  if (!cves.ok) throw new Error(`Could not load threat details: ${cves.error.message}`);
  const byVersion = new Map(versions.rows.map((v) => [`${v.threat_id}:${v.version}`, v.snapshot]));
  const intel = new Map<string, Intel[]>();
  for (const c of cves.rows) intel.set(c.threat_id, [...(intel.get(c.threat_id) ?? []), c]);
  for (const t of threats) {
    const snapshot = readSnapshot(byVersion.get(`${t.id}:${t.current_version}`));
    if (!snapshot) continue;
    const mine = (intel.get(t.id) ?? []).filter((c) => snapshot.cves.includes(c.cve_id));
    const epss = mine.map((c) => c.epss).filter((e) => e !== null && e !== undefined).map(Number);
    const listed = mine.filter((c) => c.kev_date_added);
    out.set(t.id, { severity: snapshot.severity, knownExploited: listed.length > 0, ransomware: listed.some((c) => c.kev_ransomware === true), epss: epss.length > 0 ? Math.max(...epss) : null });
  }
  return out;
}

type AssetRow = { id: string; kind: AssetKind; asset_key: string };
type RegisterRow = { id: string; kind: AssetKind; asset_key: string; criticality: Criticality; environment: Environment | null; internet_facing_derived: boolean | null; internet_facing_derived_at: string | null; internet_facing_manual: boolean | null };
type Row = { id: string; threat_id: string; asset_id: string; verdict: Verdict; confidence: Confidence; status: ExposureStatus | null; check_error: unknown; priority: number; priority_reason: string };

const UPDATE_BATCH = 200;

export async function refreshPriorities(supabase: SupabaseClient, ownerId: string, opts: { now?: Date; /** Only this account's exposures on these threat_assets. */ assetIds?: string[]; /** Only these exposures. */ exposureIds?: string[] } = {}): Promise<PriorityRefresh> {
  const now = opts.now ?? new Date();
  if (opts.assetIds?.length === 0 || opts.exposureIds?.length === 0) return { ok: true, changed: 0 };
  try {
    const exposures = await readAllById<Row>((after) => {
      let q = supabase.from("threat_exposures").select("id, threat_id, asset_id, verdict, confidence, status, check_error, priority, priority_reason").eq("owner", ownerId);
      if (opts.exposureIds) q = q.in("id", opts.exposureIds);
      if (opts.assetIds) q = q.in("asset_id", opts.assetIds);
      if (after) q = q.gt("id", after);
      return q.order("id", { ascending: true }).limit(PAGE_ROWS);
    });
    // No columns yet: the code is out before its migration.
    if (!exposures.ok) return isMissingSchemaError(exposures.error) ? { ok: true, changed: 0, skipped: true } : { ok: false, error: exposures.error.message };
    if (exposures.rows.length === 0) return { ok: true, changed: 0 };

    const [threats, assets, register, targets, controls] = await Promise.all([
      loadThreatInputs(supabase),
      readAllById<AssetRow>((after) => {
        let q = supabase.from("threat_assets").select("id, kind, asset_key").eq("owner", ownerId);
        if (after) q = q.gt("id", after);
        return q.order("id", { ascending: true }).limit(PAGE_ROWS);
      }),
      readAllById<RegisterRow>((after) => {
        let q = supabase.from("assets").select("id, kind, asset_key, criticality, environment, internet_facing_derived, internet_facing_derived_at, internet_facing_manual").eq("owner", ownerId);
        if (after) q = q.gt("id", after);
        return q.order("id", { ascending: true }).limit(PAGE_ROWS);
      }),
      loadTargetContexts(supabase, ownerId),
      readAllById<{ id: string; exposure_id: string }>((after) => {
        let q = supabase.from("threat_exposure_mitigations").select("id, exposure_id").eq("owner", ownerId).is("removed_at", null);
        if (after) q = q.gt("id", after);
        return q.order("id", { ascending: true }).limit(PAGE_ROWS);
      }),
    ]);
    if (!assets.ok) return { ok: false, error: `Could not read assets: ${assets.error.message}` };
    if (!register.ok) return { ok: false, error: `Could not read the asset register: ${register.error.message}` };
    if (!controls.ok) return { ok: false, error: `Could not read mitigations: ${controls.error.message}` };
    if (!targets.complete) return { ok: false, error: "Could not read the sites' criticality." };

    const assetById = new Map(assets.rows.map((a) => [a.id, a]));
    const registerByRef = new Map(register.rows.map((a) => [`${a.kind}|${a.asset_key}`, a]));
    const mitigated = new Set(controls.rows.map((m) => m.exposure_id));

    const groups = new Map<string, { priority: number; priority_reason: string; ids: string[] }>();
    for (const e of exposures.rows) {
      const threat = threats.get(e.threat_id);
      const asset = assetById.get(e.asset_id);
      if (!asset) continue;
      const ref = registerRef(asset.kind, asset.asset_key);
      const r = registerByRef.get(`${ref.kind}|${ref.key}`);
      const p = threat
        ? threatPriority({
            ...threat,
            assetKind: asset.kind,
            assetKey: asset.asset_key,
            internetFacing: r ? effectiveInternetFacing({ derived: r.internet_facing_derived, derivedAt: r.internet_facing_derived_at, manual: r.internet_facing_manual }, now).value === "yes" : false,
            context: contextOf(targets.contexts, ref.kind, ref.key, r),
            verdict: e.verdict,
            confidence: e.confidence,
            status: e.status,
            checkFailed: Boolean(e.check_error),
            mitigated: mitigated.has(e.id),
          })
        : { score: 0, reason: "" }; // Retired from the board: nothing to rank.
      if (e.priority === p.score && e.priority_reason === p.reason) continue;
      const key = `${p.score}|${p.reason}`;
      const g = groups.get(key) ?? { priority: p.score, priority_reason: p.reason, ids: [] };
      g.ids.push(e.id);
      groups.set(key, g);
    }

    let changed = 0;
    for (const { ids, ...patch } of groups.values()) {
      for (let i = 0; i < ids.length; i += UPDATE_BATCH) {
        const batch = ids.slice(i, i + UPDATE_BATCH);
        const { error } = await supabase.from("threat_exposures").update(patch).eq("owner", ownerId).in("id", batch);
        if (error) return { ok: false, error: `Could not save priorities: ${error.message}` };
        changed += batch.length;
      }
    }
    return { ok: true, changed };
  } catch (err) {
    return { ok: false, error: (err as Error).message };
  }
}

/** For a route, after its own change has landed: a failure is logged, and the next engine run puts it right. */
export async function refreshPrioritiesQuietly(supabase: SupabaseClient, ownerId: string, opts: { assetIds?: string[]; exposureIds?: string[]; now?: Date }): Promise<void> {
  const r = await refreshPriorities(supabase, ownerId, opts);
  if (!r.ok) console.error(`[threatWatch] priorities not refreshed: ${r.error}`);
}
