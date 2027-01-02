// What a DNS record says is there, for the providers whose DNS we read.
import { isRestrictedAddress } from "../restrictedAddress";

/** AWS's name for a load balancer that only answers inside the customer's own network. */
const INTERNAL_AWS = /^(dualstack\.)?internal-[^/]*\.elb\.amazonaws\.com$/i;

/** What `name` points at, or null when it isn't a system someone can reach by that name. */
export function dnsSystem(type: string, name: string, targets: readonly string[], through: string | null = null): { host: string; name: string } | null {
  if (type !== "A" && type !== "AAAA" && type !== "CNAME") return null;
  // "*" is no one system. A label that starts with _ proves or signs something (_acme-challenge, _domainkey).
  if (name.split(".").some((label) => label === "*" || label.startsWith("_"))) return null;
  // A private address can't be reached from outside, unless the provider passes visitors on to it.
  const open = targets.find((t) => t && (through !== null || (!INTERNAL_AWS.test(t) && !(/^[\d.]+$|:/.test(t) && isRestrictedAddress(t)))));
  return open ? { host: name, name: `points to ${open}${through ? `, through ${through}` : ""}`.slice(0, 200) } : null;
}
