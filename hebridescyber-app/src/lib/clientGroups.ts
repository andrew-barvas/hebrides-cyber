// Client records as the browser sees them (MS-01), and sites grouped by client.
// The server side is clients.ts.

export type Client = { id: string; name: string; contactName: string | null; contactEmail: string | null; archived: boolean };
export type ClientRecords = {
  /** False below the Agency plan: they can look, tidy up and delete, not add. */
  canEdit: boolean;
  clients: Client[];
  /** Client id by site id. A site with no client isn't here. */
  sites: Record<string, string>;
};
export type SiteGroup<T> = { client: Client | null; sites: T[] };

/** Sites under each client in name order, then those with none. One group with no client when nothing is assigned. */
export function groupByClient<T extends { id: string }>(sites: readonly T[], records: Pick<ClientRecords, "clients" | "sites"> | null): SiteGroup<T>[] {
  const byClient = (records?.clients ?? []).map((client) => ({ client, sites: sites.filter((s) => records!.sites[s.id] === client.id) })).filter((g) => g.sites.length > 0);
  const placed = new Set(byClient.flatMap((g) => g.sites));
  const rest = sites.filter((s) => !placed.has(s));
  return rest.length > 0 ? [...byClient, { client: null, sites: rest }] : byClient;
}
