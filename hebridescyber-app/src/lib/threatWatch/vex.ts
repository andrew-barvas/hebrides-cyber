// The Threat Watch VEX export (docs/THREAT-WATCH.md §3.8, §7.2, E-80 phase
// 7b): for one threat, a CycloneDX 1.5 document that says, asset by asset,
// whether the account is affected. GET /api/v1/threats/{slug}/vex serves it.
//
// One vulnerability entry per CVE per asset, because each asset has its own
// answer. What each state means here:
//   not_affected  an approved "not affected" statement. Its justification is
//                 one of the five we store (OpenVEX/CISA's), mapped to
//                 CycloneDX's list (vexJustifications.ts); the original is
//                 kept as a property.
//   resolved      a check confirmed the fix.
//   exploitable   Exposed and not fixed, including an accepted risk.
//   in_triage     everything we can't vouch for either way: possibly
//                 exposed, patched but not confirmed, no longer seen, or a
//                 check that failed. Never not_affected.
// An asset that was checked and never affected isn't listed: the absence of
// evidence isn't a statement. A read that failed is an error from the loader,
// never an empty document.
import { randomUUID } from "node:crypto";
import type { SupabaseClient } from "@supabase/supabase-js";
import type { CycloneDxBom, SbomAnalysisState, SbomVulnerability } from "../sbomExport";
import { readAllById } from "../pagedRead";
import type { AssetKind, Verdict } from "./reasons";
import type { ExposureStatus } from "./transitions";
import { CYCLONEDX_JUSTIFICATION, isJustification } from "./vexJustifications";

export type VexExposure = {
  id: string;
  status: ExposureStatus | null;
  verdict: Verdict;
  vexJustification: string | null;
  vexDetail: string | null;
  acceptedUntil: string | null;
  lastChangedAt: string;
  asset: { id: string; kind: AssetKind; key: string; label: string };
};
export type VexThreat = { slug: string; name: string; severity: "critical" | "high" | "medium"; summary: string; cves: string[] };

type Property = { name: string; value: string };
export type VexComponent = { type: "application" | "device"; name: string; "bom-ref": string; properties: Property[] };
export type VexVulnerability = Omit<SbomVulnerability, "analysis"> & {
  analysis: { state: SbomAnalysisState; justification?: string; response?: string[]; detail?: string; lastUpdated: string };
  properties: Property[];
};
export type ThreatVexBom = Omit<CycloneDxBom, "components" | "vulnerabilities"> & { components: VexComponent[]; vulnerabilities: VexVulnerability[] };

const TOOL = { vendor: "Hebrides Cyber", name: "Threat Watch", version: "1" };
const COMPONENT_TYPE: Record<AssetKind, VexComponent["type"]> = { web_host: "application", service: "application", device: "device", kit_item: "device" };
const NVD = (cve: string) => ({ name: "NVD", url: `https://nvd.nist.gov/vuln/detail/${cve}` });

type Analysis = { state: SbomAnalysisState; justification?: string; detail: string; response?: string[] };

/** What one exposure says, in VEX terms. Pure. Null: nothing to say. */
export function vexAnalysis(e: Pick<VexExposure, "status" | "verdict" | "vexJustification" | "vexDetail" | "acceptedUntil">): Analysis | null {
  if (e.status === "not_affected") {
    // Without a stored justification it can't be a statement: say we don't know.
    if (!isJustification(e.vexJustification)) return { state: "in_triage", detail: "Marked not affected without a recorded reason." };
    return { state: "not_affected", justification: CYCLONEDX_JUSTIFICATION[e.vexJustification], detail: e.vexDetail ?? "" };
  }
  if (e.status === "verified_fixed") return { state: "resolved", detail: "A check confirmed the fix.", response: ["update"] };
  if (e.verdict === "error") return { state: "in_triage", detail: "We couldn't check this asset, so we can't say either way." };
  if (e.status === null) return null;
  if (e.status === "no_longer_seen") return { state: "in_triage", detail: "No longer seen, but a fix wasn't confirmed." };
  if (e.status === "patched_unverified") return { state: "in_triage", detail: "Marked as patched, not yet confirmed by a check.", response: ["update"] };
  if (e.verdict === "possibly_exposed") return { state: "in_triage", detail: "Possibly exposed: we couldn't read the version to be sure." };
  if (e.status === "risk_accepted") {
    const until = e.acceptedUntil ? ` until ${e.acceptedUntil.slice(0, 10)}` : "";
    return { state: "exploitable", detail: `Exposed. The risk is accepted${until}; it isn't fixed.`, response: ["will_not_fix"] };
  }
  if (e.verdict === "exposed") return { state: "exploitable", detail: "Exposed, not yet fixed.", response: ["update"] };
  return { state: "in_triage", detail: "Not confirmed either way." };
}

const ref = (prefix: string, id: string) => `${prefix}-${id}`;

/** The document. Pure: the caller supplies the time and serial number. */
export function buildThreatVex(args: { threat: VexThreat; exposures: readonly VexExposure[]; generatedAt: string; serial?: string; siteUrl: string }): ThreatVexBom {
  const { threat } = args;
  const listed = args.exposures.map((e) => ({ e, analysis: vexAnalysis(e) })).filter((x): x is { e: VexExposure; analysis: Analysis } => x.analysis !== null);
  const assets = new Map<string, VexExposure["asset"]>();
  for (const { e } of listed) assets.set(e.asset.id, e.asset);
  const components: VexComponent[] = [...assets.values()]
    .sort((a, b) => a.label.localeCompare(b.label))
    .map((a) => ({ type: COMPONENT_TYPE[a.kind], name: a.label, "bom-ref": ref("asset", a.id), properties: [{ name: "hebridescyber:asset_kind", value: a.kind }] }));
  const threatUrl = `${args.siteUrl}/dashboard/threats/${encodeURIComponent(threat.slug)}`;
  // A threat with no CVE is still named, by our own id for it.
  const ids = threat.cves.length > 0 ? [...threat.cves].sort() : [`HC-THREAT-${threat.slug}`];
  const vulnerabilities: VexVulnerability[] = [];
  for (const id of ids) {
    for (const { e, analysis } of listed) {
      const v: VexVulnerability = {
        "bom-ref": ref("vuln", `${id}-${e.id}`),
        id,
        source: id.startsWith("CVE-") ? NVD(id) : { name: "Hebrides Cyber Threat Watch", url: threatUrl },
        ratings: [{ severity: threat.severity, method: "other" }],
        description: threat.summary || threat.name,
        affects: [{ ref: ref("asset", e.asset.id) }],
        analysis: {
          state: analysis.state,
          ...(analysis.justification ? { justification: analysis.justification } : {}),
          ...(analysis.response ? { response: analysis.response } : {}),
          ...(analysis.detail ? { detail: analysis.detail } : {}),
          lastUpdated: e.lastChangedAt,
        },
        properties: [
          { name: "hebridescyber:threat", value: threat.slug },
          { name: "hebridescyber:status", value: e.status ?? "none" },
          ...(analysis.state === "not_affected" && e.vexJustification ? [{ name: "hebridescyber:justification", value: e.vexJustification }] : []),
        ],
      };
      vulnerabilities.push(v);
    }
  }
  return {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    serialNumber: `urn:uuid:${args.serial ?? randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: args.generatedAt,
      tools: [TOOL],
      component: { type: "application", name: `Threat Watch: ${threat.name}`, "bom-ref": ref("threat", threat.slug) },
      properties: [{ name: "hebridescyber:threat_url", value: threatUrl }],
    },
    components,
    vulnerabilities,
  };
}

export type VexLoad = { ok: true; threat: VexThreat; exposures: VexExposure[] } | { ok: false; status: 404 | 500 | 503; error: string };

/** Read what buildThreatVex needs for one account and one published threat. */
export async function loadThreatVex(supabase: SupabaseClient, ownerId: string, slug: string): Promise<VexLoad> {
  const { data: t, error } = await supabase.from("threats").select("id, slug, name, severity, summary").eq("slug", slug).eq("status", "published").maybeSingle();
  if (error) return { ok: false, status: 500, error: error.message };
  const threat = t as { id: string; slug: string; name: string; severity: VexThreat["severity"]; summary: string | null } | null;
  if (!threat) return { ok: false, status: 404, error: "Threat not found" };
  const cves = await supabase.from("threat_cves").select("cve_id").eq("threat_id", threat.id);
  if (cves.error) return { ok: false, status: 500, error: cves.error.message };
  const rows = await readAllById<{ id: string; asset_id: string; status: ExposureStatus | null; verdict: Verdict; vex_justification: string | null; vex_detail: string | null; accepted_until: string | null; last_changed_at: string }>((after) => {
    let q = supabase.from("threat_exposures").select("id, asset_id, status, verdict, vex_justification, vex_detail, accepted_until, last_changed_at").eq("owner", ownerId).eq("threat_id", threat.id).order("id", { ascending: true }).limit(500);
    if (after) q = q.gt("id", after);
    return q;
  });
  if (!rows.ok) return { ok: false, status: rows.error.code === "42703" || rows.error.code === "42P01" ? 503 : 500, error: rows.error.message };
  const assetIds = [...new Set(rows.rows.map((r) => r.asset_id))];
  const assets = new Map<string, VexExposure["asset"]>();
  for (let i = 0; i < assetIds.length; i += 300) {
    const { data, error: assetError } = await supabase.from("threat_assets").select("id, kind, asset_key, label").eq("owner", ownerId).in("id", assetIds.slice(i, i + 300));
    if (assetError) return { ok: false, status: 500, error: assetError.message };
    for (const a of (data ?? []) as Array<{ id: string; kind: AssetKind; asset_key: string; label: string }>) assets.set(a.id, { id: a.id, kind: a.kind, key: a.asset_key, label: a.label });
  }
  const exposures: VexExposure[] = [];
  for (const r of rows.rows) {
    const asset = assets.get(r.asset_id);
    // An exposure whose asset can't be found can't be described: say so rather than drop it.
    if (!asset) return { ok: false, status: 500, error: `asset ${r.asset_id} of exposure ${r.id} not found` };
    exposures.push({ id: r.id, status: r.status, verdict: r.verdict, vexJustification: r.vex_justification, vexDetail: r.vex_detail, acceptedUntil: r.accepted_until, lastChangedAt: r.last_changed_at, asset });
  }
  return {
    ok: true,
    threat: { slug: threat.slug, name: threat.name, severity: threat.severity, summary: threat.summary ?? "", cves: ((cves.data ?? []) as Array<{ cve_id: string }>).map((c) => c.cve_id) },
    exposures,
  };
}
