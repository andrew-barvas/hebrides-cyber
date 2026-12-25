// The scan-side hooks (docs/ASSET-REGISTER.md §7.1): after a scan's
// asset_inventory sync, and after the EASM step. Both are best-effort and
// never throw: a scan's outcome never depends on the register.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { ScanResults } from "../scanners";
import { webHostKey } from "./keys";
import { compact, observeInventoryHost, type InventoryRow } from "./observe";
import { recordObservations } from "./store";
import { forPublicLog } from "../publicLog";

/**
 * The hostnames one scan's own lists cover, as syncAssetInventory() stores
 * them: the root, plus Subfinder's list when it ran (else recon's crt.sh
 * list), with how the subdomains were found.
 */
export function scanHostnames(
  targetUrl: string,
  results: Pick<ScanResults, "recon">,
  extended: Record<string, unknown> | undefined
): { root: string | null; hosts: string[]; via: "subfinder" | "recon" | null } {
  let root: string | null = null;
  try {
    root = new URL(targetUrl).hostname;
  } catch {
    return { root: null, hosts: [], via: null };
  }
  const hosts = [root];
  let via: "subfinder" | "recon" | null = null;
  const sub = extended?.subdomains as { status?: string; subdomains?: Array<{ host: string }> } | undefined;
  if (sub?.status === "completed" && Array.isArray(sub.subdomains)) {
    via = "subfinder";
    for (const s of sub.subdomains) if (s?.host && s.host !== root) hosts.push(s.host);
  } else if (results.recon?.status === "checked") {
    via = "recon";
    for (const s of results.recon.subdomains ?? []) if (s?.name && s.name !== root) hosts.push(s.name);
  }
  return { root, hosts: [...new Set(hosts)], via };
}

/** Hosts this scan reached from the internet: the root when the HTTP checks ran, and every host httpx found live. */
export function reachedHosts(root: string | null, results: Pick<ScanResults, "headers">, extended: Record<string, unknown> | undefined): Set<string> {
  const reached = new Set<string>();
  const rootKey = webHostKey(root);
  if (rootKey && results.headers?.status === "checked") reached.add(rootKey);
  const httpx = extended?.httpx as { status?: string; results?: Array<{ host?: string; input?: string }> } | undefined;
  if (httpx?.status === "completed" && Array.isArray(httpx.results)) {
    for (const r of httpx.results) {
      const key = webHostKey(r?.input ?? r?.host ?? null);
      if (key) reached.add(key);
    }
  }
  return reached;
}

async function readInventoryRows(sb: SupabaseClient, owner: string, hostnames: string[]): Promise<InventoryRow[]> {
  const rows: InventoryRow[] = [];
  for (let i = 0; i < hostnames.length; i += 200) {
    const { data, error } = await sb.from("asset_inventory").select("id, hostname, first_seen_at, last_seen_at").eq("owner", owner).in("hostname", hostnames.slice(i, i + 200));
    if (error) throw new Error(`asset_inventory: ${error.message}`);
    rows.push(...((data ?? []) as InventoryRow[]));
  }
  return rows;
}

/** After syncAssetInventory(): the scan's root and subdomains, with the root's internet-facing evidence. */
export async function registerScanHosts(
  sb: SupabaseClient,
  owner: string,
  targetUrl: string,
  results: Pick<ScanResults, "recon" | "headers">,
  extended: Record<string, unknown> | undefined,
  now: Date = new Date()
): Promise<void> {
  try {
    const { root, hosts, via } = scanHostnames(targetUrl, results, extended);
    if (hosts.length === 0) return;
    const reached = reachedHosts(root, results, extended);
    const rows = await readInventoryRows(sb, owner, hosts);
    const nowIso = now.toISOString();
    const observations = compact(
      rows.map((r) => {
        const key = webHostKey(r.hostname);
        return observeInventoryHost(r, "scan_inventory", r.hostname === root ? null : via, key && reached.has(key) ? nowIso : null);
      })
    );
    await recordObservations(sb, owner, observations, { now, context: "scan hosts" });
  } catch (err) {
    console.error(`[assetRegister] scan hosts failed for account ${owner}:`, forPublicLog((err as Error).message));
  }
}

/** After runEasmDiscovery(): the hosts it added, as easm sources with how they were found. */
export async function registerEasmHosts(sb: SupabaseClient, owner: string, found: ReadonlyMap<string, "crt.sh" | "dns-brute">, now: Date = new Date()): Promise<void> {
  try {
    if (found.size === 0) return;
    const rows = await readInventoryRows(sb, owner, [...found.keys()]);
    const observations = compact(rows.map((r) => observeInventoryHost(r, "easm", found.get(r.hostname) ?? null)));
    await recordObservations(sb, owner, observations, { now, context: "easm hosts" });
  } catch (err) {
    console.error("[assetRegister] EASM hosts failed:", forPublicLog((err as Error).message));
  }
}
