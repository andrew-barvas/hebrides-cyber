// What makes one of an agency's clients urgent today, beside the findings
// already on the Clients page: exposure to a tracked threat, an expired or
// expiring certificate, a site that is down, a finding past its fix deadline.
// Counted by the Overview's own rules (pulse.ts), so the two can't disagree.
//
// Each source is read once for the whole account and then split by client.
// Server-only (service role): every read here names the account.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { hostOf } from "./findingLifecycle";
import { chunk, readAllRows, type ReadError } from "./pagedRead";
import { planGate } from "./planAccess";
import type { PortfolioInput } from "./portfolioReport";
import { countCertificates, countThreats, countUptime, RECENT_CHECK_DAYS, type PulseSection } from "./pulse";
import { SECTION_WORDS } from "./pulseText";
import { DEFAULT_SLA_POLICY, policyFromRow, slaItem, type LifecycleRow, type SlaPolicyRow } from "./slaMonitoring";
import { THREAT_EXPOSURES_TIER, threatWatchEnabled } from "./threatWatch/config";

/** Null: the account doesn't use it, this person may not see it, or it couldn't be read (`couldNotCheck` says which). Never zero. */
export type ClientSignals = { threats: number | null; certsExpired: number | null; sitesDown: number | null; overdue: number | null; certsExpiring: number | null };
export type ClientSignalsRead = { byClient: Map<string, ClientSignals>; /** In words, for the page. */ couldNotCheck: string[] };

const fail = (error: ReadError): never => {
  throw new Error(error.message);
};

/** `shared`: read by a team member, who doesn't see uptime, as on the Overview. */
export async function loadClientSignals(db: SupabaseClient, ownerId: string, input: PortfolioInput, clientOf: ReadonlyMap<string, string>, { shared }: { shared: boolean }): Promise<ClientSignalsRead> {
  const now = input.now ?? new Date();
  const couldNotCheck: string[] = [];
  const attempt = async <T>(section: PulseSection, load: () => Promise<T | null>): Promise<T | null> => {
    try {
      return await load();
    } catch (err) {
      console.error(`[clients] ${section} could not be read:`, (err as Error).message);
      couldNotCheck.push(SECTION_WORDS[section]);
      return null;
    }
  };

  const hosts = new Map<string, Set<string>>();
  for (const site of input.sites) {
    const host = hostOf(site.targetUrl);
    const client = host && clientOf.get(host);
    if (client) hosts.set(client, (hosts.get(client) ?? new Set()).add(host));
  }

  const [exposures, expires, monitors, late] = await Promise.all([
    attempt("threats", async () => {
      if (!threatWatchEnabled()) return null;
      const gate = await planGate(db, ownerId, THREAT_EXPOSURES_TIER);
      if (gate === "error") return fail({ message: "plan lookup failed" });
      if (gate === "denied") return null;
      const [rows, assets] = await Promise.all([
        readAllRows<{ id: string; asset_id: string; verdict: string; status: string | null }>(() => db.from("threat_exposures").select("id, asset_id, verdict, status").eq("owner", ownerId).eq("verdict", "exposed")),
        readAllRows<{ id: string; kind: string; asset_key: string }>(() => db.from("threat_assets").select("id, kind, asset_key").eq("owner", ownerId).in("kind", ["web_host", "service"])),
      ]);
      for (const read of [rows, assets]) if (!read.ok) return isMissingSchemaError(read.error) ? null : fail(read.error);
      if (!rows.ok || !assets.ok) return null;
      // A service is its website's: "shop.example:22/tcp".
      const hostOfAsset = new Map(assets.rows.map((a) => [a.id, (a.kind === "service" ? a.asset_key.replace(/:[0-9]+\/[a-z]+$/, "") : a.asset_key).toLowerCase()]));
      return rows.rows.map((r) => ({ ...r, host: hostOfAsset.get(r.asset_id) ?? "" }));
    }),
    attempt("certificates", async () => {
      const recent = now.getTime() - RECENT_CHECK_DAYS * 86_400_000;
      const hostOfScan = new Map(input.sites.flatMap((s) => (s.scan && Date.parse(s.scan.completedAt) >= recent ? [[s.scan.id, hostOf(s.targetUrl) ?? ""] as const] : [])));
      const out = new Map<string, string>();
      for (const ids of chunk([...hostOfScan.keys()])) {
        const { data, error } = await db.from("scan_results").select("scan_id, tls:results->tls").in("scan_id", ids).limit(ids.length);
        if (error) return fail(error);
        for (const r of (data ?? []) as Array<{ scan_id: string; tls: { status?: string; certificateExpiresAt?: string } | null }>) {
          if (r.tls?.status === "checked" && r.tls.certificateExpiresAt) out.set(hostOfScan.get(r.scan_id)!, r.tls.certificateExpiresAt);
        }
      }
      return out;
    }),
    attempt("uptime", async () => {
      if (shared) return null;
      const read = await readAllRows<{ id: string; target_url: string; last_status: string | null; last_checked_at: string | null }>(() => db.from("uptime_monitors").select("id, target_url, last_status, last_checked_at").eq("owner", ownerId));
      if (!read.ok) return isMissingSchemaError(read.error) ? null : fail(read.error);
      return read.rows;
    }),
    attempt("deadlines", async () => {
      const [open, policy] = await Promise.all([
        readAllRows<LifecycleRow & { id: string }>(() => db.from("finding_lifecycle").select("id, target_host, check_id, severity, title, first_seen_at, resolved_at").eq("owner", ownerId).is("resolved_at", null)),
        db.from("sla_policies").select("critical_days, high_days, medium_days, low_days, warn_days, alerts_enabled").eq("owner", ownerId).maybeSingle(),
      ]);
      if (!open.ok) return isMissingSchemaError(open.error) ? null : fail(open.error);
      // The default deadlines would be wrong for an account that set its own.
      if (policy.error && !isMissingSchemaError(policy.error)) return fail(policy.error);
      const days = policy.data ? policyFromRow(policy.data as SlaPolicyRow) : DEFAULT_SLA_POLICY;
      return open.rows.filter((r) => slaItem(r, days, now, input.triage)?.state === "breached").map((r) => r.target_host.toLowerCase());
    }),
  ]);

  const byClient = new Map<string, ClientSignals>();
  for (const [client, own] of hosts) {
    const certificates = expires && countCertificates(own, expires, now);
    byClient.set(client, {
      threats: exposures && countThreats(exposures.filter((e) => own.has(e.host))).exposed,
      certsExpired: certificates && certificates.expired,
      sitesDown: monitors && countUptime(monitors.filter((u) => own.has(hostOf(u.target_url) ?? "")), now).down,
      overdue: late && late.filter((host) => own.has(host)).length,
      certsExpiring: certificates && certificates.expiringSoon,
    });
  }
  return { byClient, couldNotCheck };
}
