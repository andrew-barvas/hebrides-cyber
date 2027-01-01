// An agency's clients (migration 166): a name, and which of the account's
// monitored sites are theirs. A client is a label for sorting and reporting.
// It gives nobody access to anything, and deleting one leaves its sites, scans
// and findings as they were.
//
// Sites are matched by host name, like scans and findings, so a site that is
// removed and added again is still its client's. Server-only (service role):
// every read and write here names the account.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { ClientSignals } from "./clientSignals";
import { isMissingSchemaError } from "./dbErrors";
import { hostOf } from "./findingLifecycle";
import { chunk, readAllRows, type ReadError } from "./pagedRead";
import { summarisePortfolio, type PortfolioInput, type PortfolioSite, type PortfolioSummary } from "./portfolioReport";

export const MAX_CLIENTS = 500;

export type ClientRow = { id: string; name: string; archived_at: string | null; logo_url: string | null };
const CLIENT_COLUMNS = "id, name, archived_at, logo_url";
type SiteLink = { id: string; host: string; client_id: string };

export type ClientFailure = { ok: false; status: 400 | 404 | 409 | 500 | 503; error: string };
const failure = (e: ReadError): ClientFailure => {
  if (isMissingSchemaError(e)) return { ok: false, status: 503, error: "Clients aren't available on this server yet." };
  if (e.code === "23505") return NAME_TAKEN;
  return { ok: false, status: 500, error: e.message };
};
const NAME_TAKEN: ClientFailure = { ok: false, status: 409, error: "You already have a client with that name." };
const NOT_FOUND: ClientFailure = { ok: false, status: 404, error: "Client not found" };

const readClients = (db: SupabaseClient, ownerId: string) => readAllRows<ClientRow>(() => db.from("clients").select(CLIENT_COLUMNS).eq("owner", ownerId));
const readLinks = (db: SupabaseClient, ownerId: string) => readAllRows<SiteLink>(() => db.from("client_sites").select("id, host, client_id").eq("owner", ownerId));

export async function loadClients(db: SupabaseClient, ownerId: string): Promise<{ ok: true; clients: ClientRow[]; clientOf: Map<string, string> } | ClientFailure> {
  const [clients, links] = await Promise.all([readClients(db, ownerId), readLinks(db, ownerId)]);
  if (!clients.ok) return failure(clients.error);
  if (!links.ok) return failure(links.error);
  return { ok: true, clients: clients.rows, clientOf: new Map(links.rows.map((l) => [l.host, l.client_id])) };
}

const sameName = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();

export async function createClient(db: SupabaseClient, ownerId: string, name: string): Promise<{ ok: true; client: ClientRow } | ClientFailure> {
  const existing = await readClients(db, ownerId);
  if (!existing.ok) return failure(existing.error);
  if (existing.rows.some((c) => sameName(c.name, name))) return NAME_TAKEN;
  if (existing.rows.length >= MAX_CLIENTS) return { ok: false, status: 409, error: `An account can have at most ${MAX_CLIENTS} clients. Delete one you don't need first.` };
  const { data, error } = await db.from("clients").insert({ owner: ownerId, name }).select(CLIENT_COLUMNS).single();
  if (error) return failure(error);
  return { ok: true, client: data as ClientRow };
}

async function monitoredHosts(db: SupabaseClient, ownerId: string): Promise<{ ok: true; hosts: Set<string | null> } | ClientFailure> {
  const targets = await readAllRows<{ id: string; target_url: string }>(() => db.from("monitored_targets").select("id, target_url").eq("owner", ownerId));
  return targets.ok ? { ok: true, hosts: new Set(targets.rows.map((t) => hostOf(t.target_url))) } : failure(targets.error);
}
const notMonitored = (host: string): ClientFailure => ({ ok: false, status: 400, error: `${host} isn't one of your monitored sites.` });
const uniqueHosts = (hosts: string[]) => [...new Set(hosts.map((h) => h.toLowerCase()))];

const giveSites = (db: SupabaseClient, ownerId: string, hosts: string[], clientId: string) =>
  db.from("client_sites").upsert(hosts.map((host) => ({ owner: ownerId, host, client_id: clientId })), { onConflict: "owner,host" });

/** Makes these sites one client's, or nobody's. The client's other sites stay as they are. */
export async function chooseClientFor(db: SupabaseClient, ownerId: string, hosts: string[], clientId: string | null): Promise<{ ok: true; name: string | null } | ClientFailure> {
  const wanted = uniqueHosts(hosts);
  const [monitored, existing] = await Promise.all([monitoredHosts(db, ownerId), readClients(db, ownerId)]);
  if (!monitored.ok) return monitored;
  if (!existing.ok) return failure(existing.error);
  const client = clientId === null ? null : existing.rows.find((c) => c.id === clientId);
  if (client === undefined) return NOT_FOUND;
  if (client?.archived_at) return { ok: false, status: 409, error: "This client is archived. Bring them back first." };
  const unknown = wanted.find((h) => !monitored.hosts.has(h));
  if (unknown) return notMonitored(unknown);
  if (client === null) {
    for (const some of chunk(wanted)) {
      const { error } = await db.from("client_sites").delete().eq("owner", ownerId).in("host", some);
      if (error) return failure(error);
    }
    return { ok: true, name: null };
  }
  const { error } = await giveSites(db, ownerId, wanted, client.id);
  return error ? failure(error) : { ok: true, name: client.name };
}

/** The names to choose from, by name. */
export async function clientNames(db: SupabaseClient, ownerId: string): Promise<{ ok: true; clients: SiteClients["clients"] } | ClientFailure> {
  const read = await readClients(db, ownerId);
  return read.ok ? { ok: true, clients: siteClients(read.rows, new Map()).clients } : failure(read.error);
}

/** For the Assets page: the names to choose from, and whose each site is. */
export type SiteClients = { clients: { id: string; name: string; archived: boolean }[]; clientOf: Record<string, string> };
export const siteClients = (clients: ClientRow[], clientOf: Map<string, string>): SiteClients => ({
  clients: clients.map(({ id, name, archived_at }) => ({ id, name, archived: archived_at !== null })).sort((a, b) => a.name.localeCompare(b.name)),
  clientOf: Object.fromEntries(clientOf),
});

export type ClientChange = { name?: string; archived?: boolean; /** Every monitored site that is theirs from now on. One that isn't monitored just now keeps its client. */ hosts?: string[] };

export async function updateClient(db: SupabaseClient, ownerId: string, clientId: string, change: ClientChange, now: Date = new Date()): Promise<{ ok: true } | ClientFailure> {
  const existing = await readClients(db, ownerId);
  if (!existing.ok) return failure(existing.error);
  const client = existing.rows.find((c) => c.id === clientId);
  if (!client) return NOT_FOUND;
  const { name } = change;
  if (name !== undefined && existing.rows.some((c) => c.id !== clientId && sameName(c.name, name))) return NAME_TAKEN;

  // Everything is checked before anything is written.
  let hosts: string[] | null = null;
  let monitored = new Set<string | null>();
  if (change.hosts) {
    hosts = uniqueHosts(change.hosts);
    const read = await monitoredHosts(db, ownerId);
    if (!read.ok) return read;
    monitored = read.hosts;
    const unknown = hosts.find((h) => !monitored.has(h));
    if (unknown) return notMonitored(unknown);
  }

  const row = {
    ...(name === undefined ? {} : { name }),
    ...(change.archived === undefined ? {} : { archived_at: change.archived ? (client.archived_at ?? now.toISOString()) : null }),
  };
  if (Object.keys(row).length > 0) {
    const { error } = await db.from("clients").update(row).eq("owner", ownerId).eq("id", clientId);
    if (error) return failure(error);
  }
  if (!hosts) return { ok: true };

  const links = await readLinks(db, ownerId);
  if (!links.ok) return failure(links.error);
  // Added first: if the second step fails, the client has a site too many, never too few.
  if (hosts.length > 0) {
    const { error } = await giveSites(db, ownerId, hosts, clientId);
    if (error) return failure(error);
  }
  const wanted = new Set(hosts);
  for (const ids of chunk(links.rows.filter((l) => l.client_id === clientId && monitored.has(l.host) && !wanted.has(l.host)).map((l) => l.id))) {
    const { error } = await db.from("client_sites").delete().eq("owner", ownerId).in("id", ids);
    if (error) return failure(error);
  }
  return { ok: true };
}

/** One client and every site that is theirs, monitored or not. */
export async function clientWithHosts(db: SupabaseClient, ownerId: string, clientId: string): Promise<{ ok: true; id: string; name: string; archivedAt: string | null; hosts: string[] } | ClientFailure> {
  const known = await loadClients(db, ownerId);
  if (!known.ok) return known;
  const client = known.clients.find((c) => c.id === clientId);
  if (!client) return NOT_FOUND;
  return { ok: true, id: client.id, name: client.name, archivedAt: client.archived_at, hosts: [...known.clientOf].filter(([, c]) => c === clientId).map(([host]) => host) };
}

/** Archives a client, keeping the date of one archived already. */
export async function archiveClient(db: SupabaseClient, ownerId: string, client: { id: string; archivedAt: string | null }, now: Date): Promise<{ ok: true } | ClientFailure> {
  if (client.archivedAt) return { ok: true };
  const { error } = await db.from("clients").update({ archived_at: now.toISOString() }).eq("owner", ownerId).eq("id", client.id);
  return error ? failure(error) : { ok: true };
}

export async function deleteClient(db: SupabaseClient, ownerId: string, clientId: string): Promise<{ ok: true; name: string; logoUrl: string | null } | ClientFailure> {
  const { data, error } = await db.from("clients").delete().eq("owner", ownerId).eq("id", clientId).select(CLIENT_COLUMNS);
  if (error) return failure(error);
  const gone = ((data ?? []) as ClientRow[])[0];
  return gone ? { ok: true, name: gone.name, logoUrl: gone.logo_url ?? null } : NOT_FOUND;
}

/** The client's name and logo address, for changing the logo (clientLogos.ts). */
export async function clientLogo(db: SupabaseClient, ownerId: string, clientId: string): Promise<{ ok: true; name: string; logoUrl: string | null } | ClientFailure> {
  const { data, error } = await db.from("clients").select(CLIENT_COLUMNS).eq("owner", ownerId).eq("id", clientId).maybeSingle();
  if (error) return failure(error);
  const row = data as ClientRow | null;
  return row ? { ok: true, name: row.name, logoUrl: row.logo_url ?? null } : NOT_FOUND;
}

export async function setClientLogo(db: SupabaseClient, ownerId: string, clientId: string, logoUrl: string | null): Promise<{ ok: true } | ClientFailure> {
  const { data, error } = await db.from("clients").update({ logo_url: logoUrl }).eq("owner", ownerId).eq("id", clientId).select("id");
  if (error) return failure(error);
  return (data ?? []).length > 0 ? { ok: true } : NOT_FOUND;
}

/** The client whose site this is, for a report's "Prepared for". Null when it's nobody's, or an archived client's. Throws when it can't be read. */
export async function clientFor(db: SupabaseClient, ownerId: string, targetUrl: string): Promise<{ name: string; logoUrl: string | null } | null> {
  const host = hostOf(targetUrl);
  if (!host) return null;
  const link = await db.from("client_sites").select("client_id").eq("owner", ownerId).eq("host", host).maybeSingle();
  if (link.error) throw new Error(link.error.message);
  if (!link.data) return null;
  const client = await db.from("clients").select(CLIENT_COLUMNS).eq("owner", ownerId).eq("id", (link.data as { client_id: string }).client_id).maybeSingle();
  if (client.error) throw new Error(client.error.message);
  const row = client.data as ClientRow | null;
  return row && !row.archived_at ? { name: row.name, logoUrl: row.logo_url ?? null } : null;
}

export type SiteSummary = Pick<PortfolioSite, "host" | "scanId" | "completedAt" | "score" | "counts" | "exploited" | "stale">;
export type ClientSummary = Pick<PortfolioSummary, "exploited"> & { id: string; name: string; /** Where the logo is kept; the page shows it through /api/clients/:id/logo. */ logo: string | null; score: number | null; counts: PortfolioSummary["totals"]; /** Sites with no completed scan yet. */ notScanned: number; /** Scanned, but not lately. */ outOfDate: number; sites: SiteSummary[] };
export type ClientsAnswer = { clients: ClientSummary[]; archived: { id: string; name: string; /** Their sites that are still monitored: archiving alone doesn't stop the scans. */ hosts: string[] }[]; unassigned: SiteSummary[] };

const brief = ({ host, scanId, completedAt, score, counts, exploited, stale }: PortfolioSite): SiteSummary => ({ host, scanId, completedAt, score, counts, exploited, stale });

/** Only the sites of one client, for its own report. */
export const sitesOfClient = (input: PortfolioInput, clientOf: Map<string, string>, clientId: string): PortfolioInput => ({
  ...input,
  sites: input.sites.filter((s) => clientOf.get(hostOf(s.targetUrl) ?? "") === clientId),
});

export type KeptClientsAnswer = { kept: { id: string; name: string; hosts: string[] }[] };

/** Pure: what we still hold for an account that has left the plan, archived ones included. */
export const keptClients = (clients: ClientRow[], clientOf: Map<string, string>): KeptClientsAnswer => ({
  kept: clients
    .map(({ id, name }) => ({ id, name, hosts: [...clientOf].filter(([, c]) => c === id).map(([host]) => host).sort() }))
    .sort((a, b) => a.name.localeCompare(b.name)),
});

/** Pure: each client from the same figures as its report, most in need of help first, in the Overview's order (docs/PULSE.md). A signal that wasn't read moves nobody up or down. */
export function summariseClients(input: PortfolioInput, clients: ClientRow[], clientOf: Map<string, string>, signals: ReadonlyMap<string, ClientSignals> = new Map()): ClientsAnswer {
  const more = (a: ClientSummary, b: ClientSummary, key: keyof ClientSignals) => (signals.get(b.id)?.[key] ?? 0) - (signals.get(a.id)?.[key] ?? 0);
  const live = clients.filter((c) => !c.archived_at);
  const rows = live.map((c): ClientSummary => {
    const s = summarisePortfolio(sitesOfClient(input, clientOf, c.id));
    return {
      id: c.id,
      name: c.name,
      logo: c.logo_url ?? null,
      score: s.averageScore,
      counts: s.totals,
      exploited: s.exploited,
      notScanned: s.sites.length - s.scanned,
      outOfDate: s.sites.filter((x) => x.scanId && x.stale).length,
      sites: s.sites.map(brief),
    };
  });
  rows.sort(
    (a, b) =>
      b.exploited - a.exploited ||
      more(a, b, "threats") ||
      more(a, b, "certsExpired") ||
      more(a, b, "sitesDown") ||
      more(a, b, "overdue") ||
      b.counts.critical - a.counts.critical ||
      more(a, b, "certsExpiring") ||
      b.notScanned + b.outOfDate - (a.notScanned + a.outOfDate) ||
      b.counts.high - a.counts.high ||
      (a.score ?? 101) - (b.score ?? 101) ||
      a.name.localeCompare(b.name)
  );
  const known = new Set(clients.map((c) => c.id));
  const nobodys = { ...input, sites: input.sites.filter((s) => !known.has(clientOf.get(hostOf(s.targetUrl) ?? "") ?? "")) };
  return {
    clients: rows,
    archived: clients
      .filter((c) => c.archived_at)
      .map(({ id, name }) => ({ id, name, hosts: [...new Set(sitesOfClient(input, clientOf, id).sites.flatMap((s) => hostOf(s.targetUrl) ?? []))].sort() }))
      .sort((a, b) => a.name.localeCompare(b.name)),
    unassigned: summarisePortfolio(nobodys).sites.map(brief),
  };
}
