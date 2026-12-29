// Addresses our servers must never be sent to on someone else's say-so: private,
// local and cloud-internal ones.
function parseIpv4ToInt(ip: string): number {
  return ip.split(".").reduce((acc, oct) => ((acc << 8) | parseInt(oct, 10)) >>> 0, 0) >>> 0;
}

const BLOCKED_IPV4_CIDRS: Array<{ network: number; mask: number }> = [
  "10.0.0.0/8",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "127.0.0.0/8",
  "169.254.0.0/16", // link-local — includes AWS/Azure/GCP metadata service
  "100.64.0.0/10",  // shared address space (RFC 6598)
  "0.0.0.0/8",
  "192.0.0.0/24",   // IETF protocol assignments
  "198.18.0.0/15",  // benchmarking
  "224.0.0.0/4",    // multicast
  "240.0.0.0/4",    // reserved
  "168.63.129.16/32", // Azure's own host service, on a public-looking address
].map((cidr) => {
  const [net, bits] = cidr.split("/");
  const prefixLen = parseInt(bits, 10);
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return { network: parseIpv4ToInt(net) & mask, mask };
});

export function isBlockedIpv4(ip: string): boolean {
  const n = parseIpv4ToInt(ip);
  return BLOCKED_IPV4_CIDRS.some(({ network, mask }) => (n & mask) === network);
}

/**
 * Extracts the IPv4 address embedded in an IPv4-mapped/compatible IPv6 address,
 * e.g. `::ffff:127.0.0.1` or its hex-compressed form `::ffff:7f00:1` (which is
 * how the WHATWG URL parser serialises the former) → "127.0.0.1". Returns null
 * when there is no embedded IPv4. Without this, `::ffff:127.0.0.1` slipped past
 * both the IPv6 and IPv4 checks and reached loopback/metadata.
 */
export function mappedIpv4(ipv6: string): string | null {
  const lower = ipv6.toLowerCase().replace(/^\[|\]$/g, "");
  const embedsV4 = lower.includes("::ffff:") || lower.startsWith("::");
  if (!embedsV4) return null;
  const dotted = lower.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (dotted) return dotted[1];
  const hex = lower.match(/::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hex) {
    const hi = parseInt(hex[1], 16);
    const lo = parseInt(hex[2], 16);
    return [hi >> 8, hi & 0xff, lo >> 8, lo & 0xff].join(".");
  }
  return null;
}

export function isBlockedIpv6(ip: string): boolean {
  const lower = ip.toLowerCase().replace(/^\[|\]$/g, "");
  // IPv4-mapped / -compatible: judge by the embedded IPv4 so loopback/metadata
  // reached via `::ffff:127.0.0.1` / `::ffff:169.254.169.254` is still blocked.
  const v4 = mappedIpv4(lower);
  if (v4) return isBlockedIpv4(v4);
  if (lower === "::" || lower === "::1") return true; // unspecified, loopback
  if (lower.startsWith("fc") || lower.startsWith("fd")) return true; // fc00::/7 unique-local
  // fe80::/10 link-local spans fe80–febf — second hextet digit is 8, 9, a or b.
  // (The old check only matched `fe8`, leaking fe9/fea/feb incl. metadata.)
  if (/^fe[89ab]/.test(lower)) return true;
  if (lower.startsWith("ff")) return true; // multicast
  // NAT64 and 6to4 carry an IPv4 address inside, which may be a private one.
  if (lower.startsWith("64:ff9b:") || lower.startsWith("2002:")) return true;
  return false;
}

/** For an IP address, not a name. */
export const isRestrictedAddress = (ip: string): boolean => (ip.includes(":") ? isBlockedIpv6(ip) : isBlockedIpv4(ip));
