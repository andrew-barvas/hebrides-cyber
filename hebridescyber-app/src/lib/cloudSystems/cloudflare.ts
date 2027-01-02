// The names a customer's Cloudflare DNS points at something on the internet,
// read with a token that holds only Zone Read and DNS Read.
import { isRestrictedAddress } from "../restrictedAddress";
import { Collector, isRefusal, MAX_PAGES, NOT_SIGNED_IN, requestInit } from "./collect";
import type { CloudListing, ListOptions } from "./types";

export type CloudflareCredentials = { apiToken: string };

const API = "https://api.cloudflare.com/client/v4";
type Zone = { id?: unknown; status?: unknown };
type DnsRecord = { type?: unknown; name?: unknown; content?: unknown; proxied?: unknown };

/** What a record says is there, or null when it isn't a system someone can reach by this name. */
function described(r: DnsRecord): { host: string; name: string } | null {
  const { type, name, content } = r;
  if (typeof type !== "string" || typeof name !== "string" || typeof content !== "string") return null;
  if (type !== "A" && type !== "AAAA" && type !== "CNAME") return null;
  // "*" is no one system. A label that starts with _ proves or signs something (_acme-challenge, _domainkey).
  if (name.split(".").some((label) => label === "*" || label.startsWith("_"))) return null;
  const through = r.proxied === true ? ", through Cloudflare" : "";
  if (type === "CNAME") return { host: name, name: `points to ${content}${through}`.slice(0, 200) };
  // A private address can't be reached from outside, unless Cloudflare passes visitors on to it.
  if (!through && isRestrictedAddress(content)) return null;
  return { host: name, name: `points to ${content}${through}` };
}

export async function listCloudflareSystems({ apiToken }: CloudflareCredentials, { fetchImpl = fetch, signal }: ListOptions = {}): Promise<CloudListing> {
  const headers = { Authorization: `Bearer ${apiToken}` };
  /** Every page of one list, or null when the token was turned away. */
  async function all<T>(path: string, perPage: number): Promise<T[] | null> {
    const items: T[] = [];
    for (let page = 1, last = 1; page <= last; page++) {
      if (page > MAX_PAGES) throw new Error("too many pages");
      const res = await fetchImpl(`${API}${path}?per_page=${perPage}&page=${page}`, requestInit(headers, signal));
      if (isRefusal(res.status)) return null;
      const body = res.ok ? ((await res.json()) as { success?: unknown; result?: unknown; result_info?: { total_pages?: unknown } }) : null;
      if (body?.success !== true || !Array.isArray(body.result)) throw new Error(`Cloudflare answered ${res.status}`);
      const total = body.result_info?.total_pages;
      // Without it we can't tell whether this is all of them.
      if (typeof total !== "number") throw new Error("Cloudflare's answer didn't say how many pages there are");
      last = total;
      items.push(...(body.result as T[]));
    }
    return items;
  }

  const zones = await all<Zone>("/zones", 50);
  // A token that can see no zone was given the wrong access. Read as "nothing there", it would clear the asset list.
  if (!zones?.length) return NOT_SIGNED_IN;
  const out = new Collector();
  for (const zone of zones) {
    // Pending and moved zones aren't the ones the internet is using.
    if (zone.status !== "active" || typeof zone.id !== "string") continue;
    await out.read("cloudflare-dns", async () => {
      const records = await all<DnsRecord>(`/zones/${encodeURIComponent(zone.id as string)}/dns_records`, 100);
      if (!records) throw new Error("no access to this zone's records");
      for (const r of records) {
        const found = described(r);
        if (found) out.add("cloudflare-dns", found.name, [found.host]);
      }
    });
  }
  return out.listing();
}
