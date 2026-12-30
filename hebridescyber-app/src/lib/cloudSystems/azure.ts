// Azure's own lists of what is open to the internet, read with the Reader role.
import { Collector, isRefusal, MAX_PAGES, NOT_SIGNED_IN, requestInit } from "./collect";
import type { CloudListing, CloudService, ListOptions } from "./types";

export type AzureCredentials = { tenantId: string; clientId: string; clientSecret: string; subscriptionId: string };

const ARM = "https://management.azure.com";
type Item = { id?: string; name?: string; location?: string; sku?: { name?: string }; properties?: Record<string, unknown> };
type Props = Record<string, unknown>;

const text = (v: unknown): string | null => (typeof v === "string" && v ? v : null);
const texts = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);
const obj = (v: unknown): Props => (v && typeof v === "object" ? (v as Props) : {});
const isOpen = (p: Props) => p.publicNetworkAccess !== "Disabled";

/** One list each: where it is, and the public hosts an entry has. */
const LISTS: Array<{ service: CloudService; path: string; version: string; hosts: (p: Props) => Array<string | null> }> = [
  { service: "azure-public-ip", path: "Microsoft.Network/publicIPAddresses", version: "2023-09-01", hosts: (p) => (text(p.ipAddress) ? [text(p.ipAddress), text(obj(p.dnsSettings).fqdn)] : []) },
  { service: "azure-app-service", path: "Microsoft.Web/sites", version: "2023-12-01", hosts: (p) => (isOpen(p) && p.state !== "Stopped" ? [text(p.defaultHostName), ...texts(p.hostNames)] : []) },
  { service: "azure-static-web", path: "Microsoft.Web/staticSites", version: "2023-12-01", hosts: (p) => (isOpen(p) ? [text(p.defaultHostname), ...texts(p.customDomains)] : []) },
  { service: "azure-container-apps", path: "Microsoft.App/containerApps", version: "2023-05-01", hosts: (p) => {
    const ingress = obj(obj(p.configuration).ingress);
    return ingress.external === true ? [text(ingress.fqdn), ...(Array.isArray(ingress.customDomains) ? ingress.customDomains.map((d) => text(obj(d).name)) : [])] : [];
  } },
  { service: "azure-aks", path: "Microsoft.ContainerService/managedClusters", version: "2023-08-01", hosts: (p) => (isOpen(p) && obj(p.apiServerAccessProfile).enablePrivateCluster !== true ? [text(p.fqdn)] : []) },
  { service: "azure-api", path: "Microsoft.ApiManagement/service", version: "2022-08-01", hosts: (p) => (isOpen(p) && p.virtualNetworkType !== "Internal" ? [text(p.gatewayUrl), text(p.developerPortalUrl)] : []) },
  { service: "azure-database", path: "Microsoft.Sql/servers", version: "2021-11-01", hosts: (p) => (isOpen(p) ? [text(p.fullyQualifiedDomainName)] : []) },
  { service: "azure-database", path: "Microsoft.DBforPostgreSQL/flexibleServers", version: "2022-12-01", hosts: (p) => (isOpen(obj(p.network)) ? [text(p.fullyQualifiedDomainName)] : []) },
  { service: "azure-database", path: "Microsoft.DBforMySQL/flexibleServers", version: "2021-05-01", hosts: (p) => (isOpen(obj(p.network)) ? [text(p.fullyQualifiedDomainName)] : []) },
  // An account's name always resolves. It is only listed when its files can be made public.
  { service: "azure-storage", path: "Microsoft.Storage/storageAccounts", version: "2023-01-01", hosts: (p) => (isOpen(p) && p.allowBlobPublicAccess === true ? [text(obj(p.primaryEndpoints).blob)] : []) },
];
const CDN_VERSION = "2023-05-01";

export async function listAzureSystems(credentials: AzureCredentials, { fetchImpl = fetch, signal }: ListOptions = {}): Promise<CloudListing> {
  const signIn = await fetchImpl(`https://login.microsoftonline.com/${encodeURIComponent(credentials.tenantId)}/oauth2/v2.0/token`, {
    ...requestInit({ "Content-Type": "application/x-www-form-urlencoded" }, signal),
    method: "POST",
    body: new URLSearchParams({ grant_type: "client_credentials", client_id: credentials.clientId, client_secret: credentials.clientSecret, scope: `${ARM}/.default` }),
  });
  if (isRefusal(signIn.status)) return NOT_SIGNED_IN;
  const token = signIn.ok ? text(obj(await signIn.json()).access_token) : null;
  if (!token) throw new Error(`Azure sign-in answered ${signIn.status}`);
  const headers = { Authorization: `Bearer ${token}` };

  async function all(path: string, version: string): Promise<Item[]> {
    const items: Item[] = [];
    let next: string | null = `${ARM}${path}?api-version=${version}`;
    for (let page = 0; next; page++) {
      // The answer says where its next page is: the token only ever goes to Azure.
      if (page >= MAX_PAGES || new URL(next).origin !== ARM) throw new Error("unexpected next page");
      const res = await fetchImpl(next, requestInit(headers, signal));
      if (!res.ok) {
        const code = text(obj(obj(await res.json().catch(() => null)).error).code);
        // The subscription has never used this service, so there is nothing to list.
        if (code === "MissingSubscriptionRegistration" || code === "SubscriptionNotRegistered") return items;
        throw new Error(`Azure answered ${res.status}`);
      }
      const body = obj(await res.json());
      if (!Array.isArray(body.value)) throw new Error("Azure's answer had no list");
      items.push(...(body.value as Item[]));
      next = text(body.nextLink);
    }
    return items;
  }

  const out = new Collector();
  const named = (i: Item) => [i.name, i.location].filter(Boolean).join(", ");
  const base = `/subscriptions/${encodeURIComponent(credentials.subscriptionId)}/providers/`;
  await Promise.all([
    ...LISTS.map((l) =>
      out.read(l.service, async () => {
        for (const item of await all(base + l.path, l.version)) out.add(l.service, named(item), l.hosts(obj(item.properties)));
      })
    ),
    out.read("azure-front-door", async () => {
      for (const profile of await all(`${base}Microsoft.Cdn/profiles`, CDN_VERSION)) {
        if (!profile.id?.startsWith("/subscriptions/")) throw new Error("a profile without its address");
        const kinds = profile.sku?.name?.endsWith("AzureFrontDoor") ? ["afdEndpoints", "customDomains"] : ["endpoints"];
        for (const kind of kinds) for (const e of await all(`${profile.id}/${kind}`, CDN_VERSION)) out.add("azure-front-door", named(e), [text(obj(e.properties).hostName)]);
      }
    }),
  ]);
  return out.listing();
}
