// Where Exploit and Threat Watch meet: the same CVE on the same system.
//
//   loadThreatCandidates()  for the tester: what Threat Watch has open on the
//                           systems in scope, to look into and add as a draft
//   loadFindingThreats()    for the customer: the threat a finding belongs with
//   loadTestResults()       for the fix tracker: what a test found about a threat
//   withCves()              adds each finding's CVEs to a report's items
//
// Neither side changes the other. A test result never moves a threat's status
// (only a check's evidence does, threatWatch/transitions.ts), and a threat never
// confirms a finding or starts a test. Each shows what the other knows, and says
// so when they disagree. So nothing can loop, and nothing here sends traffic.
//
// Test findings are for the account owner (engagementAccess.ts), but a whole team
// reads Threat Watch. So loadTestResults() is only for a caller who is the owner,
// and drafts are never in it.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import type { Loaded } from "./engagementProgress";
import type { RetestStatus } from "./engagementReportRules";
import { chunk, readAllRows } from "./pagedRead";
import { readSnapshot } from "./threatWatch/catalogue";
import { toExposureView, type ExposureDbRow } from "./threatWatch/exposures";
import type { AssetKind } from "./threatWatch/reasons";
import { SETTLED_STATUSES, STATUS_LABELS, type ExposureStatus } from "./threatWatch/transitions";

/** "www.example.com:443/tcp" is on www.example.com. */
const hostOf = (assetKey: string) => assetKey.replace(/:\d+\/[a-z]+$/, "").toLowerCase();

type Asset = { id: string; kind: AssetKind; asset_key: string; label: string };
type Exposure = ExposureDbRow & { threat_id: string };
type Threat = { id: string; slug: string; name: string; severity: "critical" | "high" | "medium"; fixText: string; cves: string[]; exploited: boolean };

const EXPOSURE_COLUMNS = "id, threat_id, asset_id, verdict, confidence, reason, evidence, status, check_error, first_seen_at, last_checked_at, last_changed_at";
const notYet = (error: { code?: string; message: string }) => isMissingSchemaError(error);

/** Rows of a table whose `column` is one of `values`, in parts short enough for a web address. */
async function readIn<T extends { id: string }>(admin: SupabaseClient, table: string, columns: string, column: string, values: readonly string[], owner?: string): Promise<Loaded<T[]>> {
  const rows: T[] = [];
  for (const part of chunk([...new Set(values)])) {
    const got = await readAllRows<T>(() => {
      const q = admin.from(table).select(columns).in(column, part);
      return owner ? q.eq("owner", owner) : q;
    });
    if (!got.ok) return { ok: false, error: got.error };
    rows.push(...got.rows);
  }
  return { ok: true, data: rows };
}

/** The published threats, by id. A draft isn't there: nobody has checked it. */
async function loadThreats(admin: SupabaseClient, ids: readonly string[]): Promise<Loaded<Map<string, Threat>>> {
  const out = new Map<string, Threat>();
  if (ids.length === 0) return { ok: true, data: out };
  const [threats, cves] = await Promise.all([
    readIn<{ id: string; slug: string; current_version: number }>(admin, "threats", "id, slug, current_version", "id", ids),
    readIn<{ id: string; threat_id: string; cve_id: string; kev_date_added: string | null }>(admin, "threat_cves", "id, threat_id, cve_id, kev_date_added", "threat_id", ids),
  ]);
  if (!threats.ok) return threats;
  if (!cves.ok) return cves;
  const listed = cves.data;
  const snapshots = new Map<string, unknown>();
  for (const part of chunk(threats.data)) {
    // The versions in use, not every one there has been.
    const versions = await readAllRows<{ id: string; threat_id: string; version: number; snapshot: unknown }>(() =>
      admin.from("threat_versions").select("id, threat_id, version, snapshot").in("threat_id", part.map((t) => t.id)).in("version", [...new Set(part.map((t) => t.current_version))]),
    );
    if (!versions.ok) return { ok: false, error: versions.error };
    for (const v of versions.rows) snapshots.set(`${v.threat_id} ${v.version}`, v.snapshot);
  }
  for (const t of threats.data) {
    const s = readSnapshot(snapshots.get(`${t.id} ${t.current_version}`));
    if (!s) continue;
    const own = listed.filter((c) => c.threat_id === t.id);
    out.set(t.id, { id: t.id, slug: t.slug, name: s.name, severity: s.severity, fixText: s.fixText, cves: own.map((c) => c.cve_id).sort(), exploited: own.some((c) => c.kev_date_added !== null) });
  }
  return { ok: true, data: out };
}

/** The account's websites and services on these hosts. Devices and office kit aren't what an engagement tests. */
async function loadAssetsOn(admin: SupabaseClient, owner: string, hosts: readonly string[]): Promise<Loaded<Asset[]>> {
  const wanted = new Set(hosts.map((h) => h.toLowerCase()));
  if (wanted.size === 0) return { ok: true, data: [] };
  const got = await readAllRows<Asset>(() => admin.from("threat_assets").select("id, kind, asset_key, label").eq("owner", owner).in("kind", ["web_host", "service"]));
  if (!got.ok) return notYet(got.error) ? { ok: true, data: [] } : { ok: false, error: got.error };
  return { ok: true, data: got.rows.filter((a) => wanted.has(hostOf(a.asset_key))) };
}

async function loadExposuresOn(admin: SupabaseClient, owner: string, assets: readonly Asset[]): Promise<Loaded<Exposure[]>> {
  const got = await readIn<Exposure>(admin, "threat_exposures", EXPOSURE_COLUMNS, "asset_id", assets.map((a) => a.id), owner);
  if (!got.ok) return notYet(got.error) ? { ok: true, data: [] } : got;
  // No status: never affected, so there is nothing to say.
  return { ok: true, data: got.data.filter((e) => e.status !== null) };
}

// ---- For the tester ----------------------------------------------------------------------

export type ThreatCandidate = {
  exposureId: string;
  host: string;
  asset: string;
  threat: { name: string; slug: string; severity: Threat["severity"]; exploited: boolean; cves: string[] };
  verdict: "exposed" | "possibly_exposed";
  verdictLabel: string;
  statusLabel: string;
  /** What was seen, in words. */
  seen: string;
  lastCheckedAt: string;
  fix: string;
  /** A finding on this system, not withdrawn, already names one of these CVEs. */
  listed: boolean;
};

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2 } as const;

/**
 * What Threat Watch has open on the systems in scope now, worst first. Version
 * reads, not proof: a lead for the tester to confirm. A system left out or taken
 * out of the engagement is never listed.
 */
export async function loadThreatCandidates(admin: SupabaseClient, engagement: { id: string; owner: string }): Promise<Loaded<ThreatCandidate[]>> {
  const [scope, findings] = await Promise.all([
    readAllRows<{ id: string; host: string; taken_out_at?: string | null }>(() => admin.from("engagement_scope_hosts").select("id, host, taken_out_at").eq("engagement_id", engagement.id).eq("included", true).is("removed_at", null)),
    readAllRows<{ id: string; host: string; cve_ids: string[] | null }>(() => admin.from("engagement_findings").select("id, host, cve_ids").eq("engagement_id", engagement.id).in("status", ["draft", "confirmed", "ruled_out"])),
  ]);
  if (!scope.ok) return { ok: false, error: scope.error };
  if (!findings.ok) return { ok: false, error: findings.error };
  const assets = await loadAssetsOn(admin, engagement.owner, scope.rows.filter((s) => !s.taken_out_at).map((s) => s.host));
  if (!assets.ok) return assets;
  const exposures = await loadExposuresOn(admin, engagement.owner, assets.data);
  if (!exposures.ok) return exposures;
  const open = exposures.data.filter((e) => !SETTLED_STATUSES.has(e.status!) && (e.verdict === "exposed" || e.verdict === "possibly_exposed"));
  const threats = await loadThreats(admin, [...new Set(open.map((e) => e.threat_id))]);
  if (!threats.ok) return threats;
  const assetOf = new Map(assets.data.map((a) => [a.id, a]));
  const named = new Set(findings.rows.flatMap((f) => (f.cve_ids ?? []).map((c) => `${f.host.toLowerCase()} ${c}`)));
  const out = open.flatMap((e): ThreatCandidate[] => {
    const asset = assetOf.get(e.asset_id);
    const threat = threats.data.get(e.threat_id);
    if (!asset || !threat) return [];
    const host = hostOf(asset.asset_key);
    const view = toExposureView(e, asset);
    return [
      {
        exposureId: e.id,
        host,
        asset: asset.label,
        threat: { name: threat.name, slug: threat.slug, severity: threat.severity, exploited: threat.exploited, cves: threat.cves },
        verdict: e.verdict as ThreatCandidate["verdict"],
        verdictLabel: view.verdictLabel,
        statusLabel: STATUS_LABELS[e.status!],
        seen: view.reasonText,
        lastCheckedAt: e.last_checked_at,
        fix: threat.fixText,
        listed: threat.cves.some((c) => named.has(`${host} ${c}`)),
      },
    ];
  });
  return {
    ok: true,
    data: out.sort(
      (a, b) =>
        Number(a.verdict === "possibly_exposed") - Number(b.verdict === "possibly_exposed") ||
        SEVERITY_ORDER[a.threat.severity] - SEVERITY_ORDER[b.threat.severity] ||
        Number(b.threat.exploited) - Number(a.threat.exploited) ||
        a.host.localeCompare(b.host) ||
        a.threat.name.localeCompare(b.threat.name),
    ),
  };
}

// ---- For the customer's engagement page ----------------------------------------------------

export type FindingThreat = { slug: string; name: string; statusLabel: string };

/** The threats each finding belongs with: one of its CVEs, on its system. By finding id. */
export async function loadFindingThreats(admin: SupabaseClient, owner: string, findings: ReadonlyArray<{ id: string; host: string; cve_ids: readonly string[] }>): Promise<Loaded<Map<string, FindingThreat[]>>> {
  const out = new Map<string, FindingThreat[]>();
  const withCve = findings.filter((f) => f.cve_ids?.length > 0);
  if (withCve.length === 0) return { ok: true, data: out };
  const assets = await loadAssetsOn(admin, owner, withCve.map((f) => f.host));
  if (!assets.ok) return assets;
  const exposures = await loadExposuresOn(admin, owner, assets.data);
  if (!exposures.ok) return exposures;
  const threats = await loadThreats(admin, [...new Set(exposures.data.map((e) => e.threat_id))]);
  if (!threats.ok) return threats;
  const hostById = new Map(assets.data.map((a) => [a.id, hostOf(a.asset_key)]));
  for (const f of withCve) {
    const bySlug = new Map<string, FindingThreat>();
    for (const e of exposures.data) {
      const threat = threats.data.get(e.threat_id);
      if (!threat || hostById.get(e.asset_id) !== f.host.toLowerCase() || !threat.cves.some((c) => f.cve_ids.includes(c))) continue;
      // A website and a service on it can both be affected: the one still open is the one to show.
      if (!bySlug.has(threat.slug) || !SETTLED_STATUSES.has(e.status!)) bySlug.set(threat.slug, { slug: threat.slug, name: threat.name, statusLabel: STATUS_LABELS[e.status!] });
    }
    if (bySlug.size > 0) out.set(f.id, [...bySlug.values()].sort((a, b) => a.name.localeCompare(b.name)));
  }
  return { ok: true, data: out };
}

// ---- For the fix tracker -------------------------------------------------------------------

export type TestResult = {
  engagementId: string;
  reference: string;
  title: string;
  cves: string[];
  confirmedAt: string | null;
  retest: { status: RetestStatus; at: string | null };
  /** Set when the test and Threat Watch don't say the same: what to do about it. */
  disagreement: string | null;
};

/** In words, when a test's latest word and the tracker's status can't both be right, or one is waiting on the other. */
export function disagreementText(status: ExposureStatus | null, retest: RetestStatus): string | null {
  if (retest === "fixed") {
    return status === "open" || status === "in_progress" ? "The retest found this fixed, but it's still open here. If you've patched it, say so above, and we'll confirm the version." : null;
  }
  if (status === "verified_fixed") return "A check here found the fixed version, but the test's last result is that the flaw was there. Ask for a retest to settle it.";
  if (status === "no_longer_seen") return "We no longer see this software, but the test's last result is that the flaw was there. Ask for a retest to settle it.";
  if (status === "not_affected") return "This is marked not affected, but a tester confirmed the flaw on this system. Look at that statement again.";
  return null;
}

/** What engagements confirmed about this threat on this asset, newest first. For the account owner only: the caller checks. */
export async function loadTestResults(admin: SupabaseClient, args: { owner: string; assetKey: string; cves: readonly string[]; status: ExposureStatus | null }): Promise<Loaded<TestResult[]>> {
  if (args.cves.length === 0) return { ok: true, data: [] };
  const found = await readAllRows<{ id: string; engagement_id: string; host: string; check_id: string; title: string; cve_ids: string[]; confirmed_at: string | null }>(() =>
    admin.from("engagement_findings").select("id, engagement_id, host, check_id, title, cve_ids, confirmed_at").eq("owner", args.owner).eq("host", hostOf(args.assetKey)).eq("status", "confirmed").overlaps("cve_ids", [...args.cves]),
  );
  if (!found.ok) return notYet(found.error) ? { ok: true, data: [] } : { ok: false, error: found.error };
  if (found.rows.length === 0) return { ok: true, data: [] };
  const ids = [...new Set(found.rows.map((f) => f.engagement_id))];
  const [engagements, reports] = await Promise.all([
    admin.from("engagements").select("id, reference").eq("owner", args.owner).in("id", ids),
    admin.from("engagement_reports").select("id, engagement_id, status").eq("owner", args.owner).in("engagement_id", ids),
  ]);
  if (engagements.error) return { ok: false, error: engagements.error };
  if (reports.error) return { ok: false, error: reports.error };
  // A retest is only shown with a published report (engagementApi.ts).
  const published = new Map(((reports.data ?? []) as Array<{ id: string; engagement_id: string; status: string }>).filter((r) => r.status !== "draft").map((r) => [r.id, r.engagement_id]));
  const items = await readIn<{ id: string; report_id: string; host: string; check_id: string; included: boolean; outcome: string; retest_status: RetestStatus; retested_at: string | null }>(admin, "engagement_report_items", "id, report_id, host, check_id, included, outcome, retest_status, retested_at", "report_id", [...published.keys()]);
  if (!items.ok) return items;
  const key = (engagementId: string | undefined, f: { host: string; check_id: string }) => `${engagementId} ${f.host} ${f.check_id}`;
  const retests = new Map(items.data.map((i) => [key(published.get(i.report_id), i), i]));
  // Once there is a report, it has the last word: a finding it left out, or didn't stand by, isn't shown (as in workList.ts).
  const reported = new Set(published.values());
  const stands = (f: { engagement_id: string; host: string; check_id: string }) => {
    if (!reported.has(f.engagement_id)) return true;
    const item = retests.get(key(f.engagement_id, f));
    return item !== undefined && item.included && item.outcome === "confirmed";
  };
  const refs = new Map(((engagements.data ?? []) as Array<{ id: string; reference: string }>).map((e) => [e.id, e.reference]));
  const newest = found.rows.filter(stands).sort((a, b) => (b.confirmed_at ?? "").localeCompare(a.confirmed_at ?? "") || a.id.localeCompare(b.id));
  return {
    ok: true,
    data: newest.flatMap((f, n): TestResult[] => {
      const reference = refs.get(f.engagement_id);
      if (reference === undefined) return [];
      const again = retests.get(key(f.engagement_id, f));
      const status = again?.retest_status ?? "not_retested";
      return [
        {
          engagementId: f.engagement_id,
          reference,
          title: f.title,
          cves: f.cve_ids.filter((c) => args.cves.includes(c)),
          confirmedAt: f.confirmed_at,
          retest: { status, at: again?.retested_at ?? null },
          // An older test says nothing about now once a newer one has looked.
          disagreement: n === 0 ? disagreementText(args.status, status) : null,
        },
      ];
    }),
  };
}

// ---- For the report -------------------------------------------------------------------------

/** Adds `cve_ids` to a report's items. They are on the finding, not on the report's copy of it. */
export async function withCves<T extends { host: string; check_id?: string | null }>(admin: SupabaseClient, engagementId: string, items: readonly T[]): Promise<Loaded<Array<T & { cve_ids: string[] }>>> {
  if (items.length === 0) return { ok: true, data: [] };
  const found = await readAllRows<{ id: string; host: string; check_id: string; cve_ids: string[] | null }>(() => admin.from("engagement_findings").select("id, host, check_id, cve_ids").eq("engagement_id", engagementId).eq("status", "confirmed"));
  if (!found.ok) return { ok: false, error: found.error };
  const cves = new Map(found.rows.map((f) => [`${f.host} ${f.check_id}`, f.cve_ids ?? []]));
  return { ok: true, data: items.map((i) => ({ ...i, cve_ids: cves.get(`${i.host} ${i.check_id}`) ?? [] })) };
}
