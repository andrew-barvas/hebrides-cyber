// What both providers' readers share: collecting hosts, and noting a list that
// couldn't be read without losing the others.
import { webHostKey } from "../assetRegister/keys";
import { isRestrictedAddress } from "../restrictedAddress";
import type { CloudListing, CloudService, CloudSystem } from "./types";

const REQUEST_MS = 15_000;
/** One list never runs for ever, whatever the provider answers. */
export const MAX_PAGES = 100;

const isIpv4 = (h: string) => /^\d+\.\d+\.\d+\.\d+$/.test(h);

export class Collector {
  private readonly found = new Map<string, CloudSystem>();
  private readonly unread = new Set<CloudService>();

  /** Adds each host that is a usable public name or address; anything else is left out. */
  add(service: CloudService, name: string, hosts: ReadonlyArray<string | null | undefined>): void {
    for (const h of hosts) {
      const host = webHostKey(h);
      if (!host || (isIpv4(host) && isRestrictedAddress(host))) continue;
      const key = `${service}|${host}`;
      if (!this.found.has(key)) this.found.set(key, { host, service, name });
    }
  }

  /** Runs one list. Any failure marks the service unread; what was already added stays. */
  async read(service: CloudService, work: () => Promise<void>): Promise<void> {
    try {
      await work();
    } catch {
      this.unread.add(service);
    }
  }

  listing(): CloudListing {
    return { signedIn: true, systems: [...this.found.values()], unread: [...this.unread].sort() };
  }
}

/** Turned away, rather than down or busy: only the customer can put it right. */
export const isRefusal = (status: number) => status === 400 || status === 401 || status === 403;

export const NOT_SIGNED_IN: CloudListing = { signedIn: false, systems: [], unread: [] };

/** A request that can't follow a redirect with the customer's credentials, or outlive the listing. */
export function requestInit(headers: Record<string, string>, signal?: AbortSignal): RequestInit {
  const own = AbortSignal.timeout(REQUEST_MS);
  return { headers, redirect: "error", signal: signal ? AbortSignal.any([signal, own]) : own };
}
