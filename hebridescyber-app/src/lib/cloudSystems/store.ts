// Looking at a connected cloud account and keeping the asset list in step with
// it (SC-35). A system goes on the list and nothing more: no monitored site
// and no asset_inventory row, so nothing scans it or checks its certificate
// until the customer adds it as a site.
import type { SupabaseClient } from "@supabase/supabase-js";
import { recordObservations } from "../assetRegister/store";
import type { SourceObservation } from "../assetRegister/sync";
import type { AwsKeys } from "../awsSigV4";
import { decryptCredentials } from "../credentialEncryption";
import { isMissingSchemaError } from "../dbErrors";
import { chunk, readAllRows } from "../pagedRead";
import { planGates } from "../planAccess";
import { forPublicLog } from "../publicLog";
import { listAwsSystems } from "./aws";
import { listAzureSystems, type AzureCredentials } from "./azure";
import { listCloudflareSystems } from "./cloudflare";
import { isCloudService, type CloudListing, type CloudService } from "./types";

export type LookOutcome =
  | { status: "read"; found: number; unread: CloudService[] }
  /** The provider turned the stored details away. */
  | { status: "refused" }
  | { status: "failed" }
  /** Nothing to look with: a provider we don't list, a role without its ARN, or one only the daily job can take. */
  | { status: "skipped" }
  | { status: "not_found" };

/** Reads one account's lists, or null when these details can't be used here. */
export type Lister = (provider: string, credentials: Record<string, string>, signal?: AbortSignal) => Promise<CloudListing | null>;

/** Our own AWS identity, which customers' read-only roles trust. Only the scheduled jobs have it. */
function platformKeys(env: Record<string, string | undefined> = process.env): AwsKeys | null {
  const [accessKeyId, secretAccessKey] = [env.PROWLER_AWS_ACCESS_KEY_ID, env.PROWLER_AWS_SECRET_ACCESS_KEY];
  return accessKeyId && secretAccessKey ? { accessKeyId, secretAccessKey } : null;
}

export const listCloudSystems: Lister = async (provider, c, signal) => {
  if (provider === "azure" && c.tenantId) return listAzureSystems(c as unknown as AzureCredentials, { signal });
  if (provider === "cloudflare" && c.apiToken) return listCloudflareSystems({ apiToken: c.apiToken }, { signal });
  if (provider !== "aws") return null;
  if (c.authMode === "role") {
    const platform = platformKeys();
    return c.roleArn && platform ? listAwsSystems({ roleArn: c.roleArn, externalId: c.externalId }, { signal, platform }) : null;
  }
  return c.accessKeyId ? listAwsSystems({ accessKeyId: c.accessKeyId, secretAccessKey: c.secretAccessKey }, { signal }) : null;
};

type Credential = { id: string; owner: string; provider: string; credentials_encrypted: unknown };
type Link = { id: string; asset_id: string; source_id: string; discovered_via: string | null; last_seen_at: string | null };
type Options = { list?: Lister; now?: Date; signal?: AbortSignal };

const COLUMNS = "id, owner, provider, credentials_encrypted";
const SOURCE = "cloud_account" as const;
const credentialOf = (sourceId: string) => sourceId.split(":")[0];

/** Every live link from the owner's cloud accounts. Throws when they can't be read. */
async function liveLinks(sb: SupabaseClient, ownerId: string): Promise<Link[]> {
  const read = await readAllRows<Link>(() => sb.from("asset_sources").select("id, asset_id, source_id, discovered_via, last_seen_at").eq("owner", ownerId).eq("source", SOURCE).is("removed_at", null));
  if (!read.ok) throw new Error(`asset_sources: ${read.error.message}`);
  return read.rows;
}

/** Marks these links removed. Another account's link to the same asset is said again, so it stays. */
async function removeLinks(sb: SupabaseClient, ownerId: string, isGone: (l: Link) => boolean, now: Date): Promise<void> {
  const links = await liveLinks(sb, ownerId);
  const touched = [...new Set(links.filter(isGone).map((l) => l.asset_id))];
  if (touched.length === 0) return;
  const keyOf = new Map<string, string>();
  for (const part of chunk(touched, 100)) {
    const { data, error } = await sb.from("assets").select("id, asset_key").eq("owner", ownerId).in("id", part);
    if (error) throw new Error(`assets: ${error.message}`);
    for (const a of (data ?? []) as Array<{ id: string; asset_key: string }>) keyOf.set(a.id, a.asset_key);
  }
  const kept = links.filter((l) => keyOf.has(l.asset_id) && !isGone(l)).map((l): SourceObservation => {
    const key = keyOf.get(l.asset_id)!;
    return { kind: "web_host", assetKey: key, label: key, source: SOURCE, sourceId: l.source_id, discoveredVia: l.discovered_via, seenAt: l.last_seen_at };
  });
  const saved = await recordObservations(sb, ownerId, kept, { completeSources: [SOURCE], alsoKeys: [...keyOf.values()].map((key) => ({ kind: "web_host" as const, key })), now, context: "cloud systems gone" });
  if (!saved) throw new Error("the asset list couldn't be saved");
}

async function save(sb: SupabaseClient, c: Credential, listing: CloudListing, now: Date): Promise<LookOutcome> {
  const at = now.toISOString();
  const sourceId = (service: string, host: string) => `${c.id}:${service}:${host}`.slice(0, 300);
  const seen = new Set(listing.systems.map((s) => sourceId(s.service, s.host)));
  const saved = await recordObservations(
    sb,
    c.owner,
    listing.systems.map((s) => ({ kind: "web_host", assetKey: s.host, label: s.host, source: SOURCE, sourceId: sourceId(s.service, s.host), sourceName: s.name, discoveredVia: s.service, seenAt: at })),
    { now, context: "cloud systems" }
  );
  if (!saved) throw new Error("the asset list couldn't be saved");
  const unread = new Set<string>(listing.unread);
  await removeLinks(sb, c.owner, (l) => credentialOf(l.source_id) === c.id && !seen.has(l.source_id) && !(isCloudService(l.discovered_via) && unread.has(l.discovered_via)), now);
  return { status: "read", found: new Set(listing.systems.map((s) => s.host)).size, unread: listing.unread };
}

async function look(sb: SupabaseClient, c: Credential, { list = listCloudSystems, now = new Date(), signal }: Options): Promise<LookOutcome> {
  let outcome: LookOutcome;
  try {
    const listing = await list(c.provider, decryptCredentials(c.credentials_encrypted), signal);
    if (!listing) return { status: "skipped" };
    outcome = listing.signedIn ? await save(sb, c, listing, now) : { status: "refused" };
  } catch (err) {
    console.error(`[cloudSystems] could not look at a cloud account of ${c.owner}:`, forPublicLog((err as Error).message));
    outcome = { status: "failed" };
  }
  const at = now.toISOString();
  const patch =
    outcome.status === "read"
      ? { systems_status: "read", systems_checked_at: at, systems_found: outcome.found, systems_unread: outcome.unread, validated_at: at }
      : { systems_status: outcome.status, systems_checked_at: at, systems_unread: [] };
  const { error } = await sb.from("cloud_credentials").update(patch).eq("id", c.id).eq("owner", c.owner);
  if (error) {
    console.error(`[cloudSystems] could not record the look for ${c.owner}:`, forPublicLog(error.message));
    return { status: "failed" };
  }
  return outcome;
}

export async function lookAtCloudAccount(sb: SupabaseClient, which: { ownerId: string; id: string }, options: Options = {}): Promise<LookOutcome> {
  const { data, error } = await sb.from("cloud_credentials").select(COLUMNS).eq("id", which.id).eq("owner", which.ownerId).maybeSingle();
  if (error) return { status: "failed" };
  return data ? look(sb, data as Credential, options) : { status: "not_found" };
}

/** After a connection is removed. Never throws: the daily look clears up what this misses. */
export async function forgetCloudAccount(sb: SupabaseClient, ownerId: string, id: string, now: Date = new Date()): Promise<void> {
  try {
    await removeLinks(sb, ownerId, (l) => credentialOf(l.source_id) === id, now);
  } catch (err) {
    console.error(`[cloudSystems] could not clear a removed connection of ${ownerId}:`, forPublicLog((err as Error).message));
  }
}

export type DailyLook = { accounts: number; found: number; refused: number; failed: number; partly: number };

/** Longest one account may take, so that one slow account can't use up the job. */
const ACCOUNT_MS = 4 * 60_000;

/** Every connected account whose plan includes it. Throws when the connections or plans can't be read. */
export async function lookAtEveryCloudAccount(sb: SupabaseClient, options: Omit<Options, "signal"> = {}): Promise<DailyLook> {
  const total: DailyLook = { accounts: 0, found: 0, refused: 0, failed: 0, partly: 0 };
  const now = options.now ?? new Date();
  const read = await readAllRows<Credential>(() => sb.from("cloud_credentials").select(COLUMNS));
  if (!read.ok) {
    if (isMissingSchemaError(read.error)) return total;
    throw new Error(`cloud_credentials: ${read.error.message}`);
  }
  const gate = await planGates(sb, [...new Set(read.rows.map((c) => c.owner))]);
  for (const c of read.rows) {
    const plan = gate(c.owner, "agency");
    if (plan === "denied") continue;
    const outcome: LookOutcome = plan === "error" ? { status: "failed" } : await look(sb, c, { ...options, now, signal: AbortSignal.timeout(ACCOUNT_MS) });
    if (outcome.status === "skipped") continue;
    total.accounts++;
    if (outcome.status === "read") {
      total.found += outcome.found;
      if (outcome.unread.length) total.partly++;
    } else if (outcome.status === "refused") total.refused++;
    else total.failed++;
  }

  // Links from a connection that is no longer there.
  const known = new Set(read.rows.map((c) => c.id));
  const all = await readAllRows<{ id: string; owner: string; source_id: string }>(() => sb.from("asset_sources").select("id, owner, source_id").eq("source", SOURCE).is("removed_at", null));
  if (!all.ok) throw new Error(`asset_sources: ${all.error.message}`);
  for (const owner of new Set(all.rows.filter((l) => !known.has(credentialOf(l.source_id))).map((l) => l.owner))) {
    await removeLinks(sb, owner, (l) => !known.has(credentialOf(l.source_id)), now);
  }
  return total;
}
