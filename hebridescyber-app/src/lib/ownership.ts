// Real domain-ownership verification: DNS TXT record or a file under
// /.well-known/. No third-party API or credentials required — just Node's
// built-in DNS resolver and fetch. This is the real implementation the
// rest of the codebase's TODOs have been pointing at.
//
// Used by src/pages/api/verify-ownership.ts (start/check) and, through
// isDomainVerified, by run-scan, the public API and the scheduled-scan queue.

import { resolveTxt, resolve4, resolve6 } from "node:dns/promises";
import type { SupabaseClient } from "@supabase/supabase-js";
import { isVerificationCurrent, type VerificationTimes } from "./verificationExpiry";

// ---- SSRF protection -------------------------------------------------------
// Resolves the target hostname and blocks private/loopback ranges before any
// scan or verification request is issued. Prevents attackers from using the
// scanner as a proxy to reach internal infrastructure.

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
  "240.0.0.0/4",    // reserved
].map((cidr) => {
  const [net, bits] = cidr.split("/");
  const prefixLen = parseInt(bits, 10);
  const mask = prefixLen === 0 ? 0 : (~0 << (32 - prefixLen)) >>> 0;
  return { network: parseIpv4ToInt(net) & mask, mask };
});

function isBlockedIpv4(ip: string): boolean {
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

function isBlockedIpv6(ip: string): boolean {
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
  return false;
}

/**
 * Validates a URL is safe to make outbound requests to.
 * Throws a descriptive error if the target resolves to a private/reserved
 * IP — callers should surface this as a 400, not a 500.
 */
export async function validateNoSsrf(targetUrl: string): Promise<string> {
  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    throw new Error("Invalid URL format");
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("Only http:// and https:// targets are permitted");
  }

  const hostname = parsed.hostname;

  // Reject bare IPs without DNS resolution — common SSRF shortcut. `new URL()`
  // already normalises alternate IPv4 encodings (decimal 2130706433, octal
  // 0177.0.0.1, hex 0x7f.0.0.1) to canonical dotted-decimal before we see them,
  // so this check sees "127.0.0.1" and blocks it.
  if (/^[\d.]+$/.test(hostname)) {
    if (isBlockedIpv4(hostname)) throw new Error(`Target IP ${hostname} is in a restricted private range`);
  }
  if (hostname.includes(":") || hostname.startsWith("[")) {
    const bare = hostname.replace(/^\[|\]$/g, "");
    if (isBlockedIpv6(bare)) throw new Error(`Target IPv6 ${hostname} is in a restricted range`);
  }

  // Resolve the hostname and block private IPs reachable via DNS rebinding.
  const [v4Results, v6Results] = await Promise.allSettled([resolve4(hostname), resolve6(hostname)]);
  const allIps = [
    ...(v4Results.status === "fulfilled" ? v4Results.value : []),
    ...(v6Results.status === "fulfilled" ? v6Results.value : []),
  ];

  if (allIps.length === 0) throw new Error(`Could not resolve hostname: ${hostname}`);

  for (const ip of allIps) {
    if (ip.includes(":")) {
      if (isBlockedIpv6(ip)) throw new Error(`${hostname} resolves to restricted IPv6 address ${ip}`);
    } else {
      if (isBlockedIpv4(ip)) throw new Error(`${hostname} resolves to restricted IP address ${ip}`);
    }
  }

  return parsed.origin;
}

export const VERIFICATION_PREFIX = "hebridescyber-verify";
export const WELL_KNOWN_PATH = "/.well-known/hebridescyber-verify.txt";

/** Extracts a bare hostname from a URL string, e.g. "https://x.com/a" -> "x.com". */
export function hostnameFromUrl(targetUrl: string): string {
  return new URL(targetUrl).hostname;
}

/**
 * Whether `ownerId` has a completed, real (DNS/file) verification on file for
 * `targetUrl`'s hostname — the persisted `verifications.verified_at` flag,
 * not a fresh live re-check. Shared by run-scan's isOwnershipVerified (which
 * also has a dev-only proof-token fallback this doesn't need), the public API
 * (src/pages/api/v1/scans.ts), and the scheduled-scan queue's enqueue/worker
 * scripts, which have no interactive token exchange to fall back to and must
 * only ever enqueue/run scans against a domain the owner has actually proven
 * they control.
 *
 * Admins bypass this entirely — same reasoning and same `users.is_admin`
 * flag as isFreeTierExhausted (src/lib/freeTier.ts): they need to test
 * scans against arbitrary targets without going through the DNS/file
 * verification dance every time.
 */
export async function isDomainVerified(
  supabaseAdmin: SupabaseClient,
  ownerId: string,
  targetUrl: string
): Promise<boolean> {
  const { data: user } = await supabaseAdmin.from("users").select("is_admin").eq("id", ownerId).maybeSingle();
  if (user?.is_admin) return true;
  return isDomainVerifiedByOwner(supabaseAdmin, ownerId, targetUrl);
}

/**
 * Has this owner proven control of the target's domain? The same lookup as
 * isDomainVerified with NO admin shortcut, for everything that sends attack
 * traffic: offensive runs, their authorisations and Exploit engagements
 * (audit gap G-03). An admin account is still an account, and a stolen admin
 * session must not be able to aim the offensive tools at a site nobody proved
 * they control.
 */
export async function isDomainVerifiedByOwner(
  supabaseAdmin: SupabaseClient,
  ownerId: string,
  targetUrl: string
): Promise<boolean> {
  let domain: string;
  try {
    domain = hostnameFromUrl(targetUrl);
  } catch {
    return false;
  }

  return isVerificationCurrent(await loadVerificationTimes(supabaseAdmin, ownerId, domain));
}

/**
 * The verification's verified_at and expires_at (migration 107). Before 107
 * is applied (the scan workers run master's code in the minutes before the
 * deploy applies migrations) expires_at doesn't exist: read verified_at alone
 * rather than refuse every scan.
 */
async function loadVerificationTimes(supabaseAdmin: SupabaseClient, ownerId: string, domain: string): Promise<VerificationTimes | null> {
  const withExpiry = await supabaseAdmin
    .from("verifications")
    .select("verified_at, expires_at")
    .eq("owner", ownerId)
    .eq("domain", domain)
    .maybeSingle();
  if (!withExpiry.error) return withExpiry.data as VerificationTimes | null;
  if ((withExpiry.error as { code?: string }).code !== "42703") return null;
  const { data } = await supabaseAdmin
    .from("verifications")
    .select("verified_at")
    .eq("owner", ownerId)
    .eq("domain", domain)
    .maybeSingle();
  return data as VerificationTimes | null;
}

/** What the DNS TXT lookup found: our record, someone else's records, or none. */
export type DnsTxtStatus = "match" | "other_txt" | "no_txt";

/**
 * Where the TXT record can live for `domain`. A `www.` host is almost always a
 * CNAME to the web host, and DNS forbids any other record beside a CNAME, so
 * its TXT record can't go on www itself: the bare domain (the zone apex, "@")
 * counts too. Whoever controls the bare domain's DNS controls www, so this
 * proves the same thing. Only `www.` is stripped; any other subdomain could
 * sit under a public suffix (co.uk) we'd need a list to tell apart.
 */
export function dnsTxtNames(domain: string): string[] {
  return domain.startsWith("www.") && domain.length > 4 ? [domain, domain.slice(4)] : [domain];
}

/** The name the dashboard tells the owner to put the TXT record on. */
export function preferredDnsTxtName(domain: string): string {
  const names = dnsTxtNames(domain);
  return names[names.length - 1];
}

/**
 * Whether `domain` (or, for a www host, its bare domain) has a DNS TXT record
 * `hebridescyber-verify=<token>`, and if not, whether it has any TXT records
 * at all (so the dashboard can tell "not added yet / still propagating" from
 * "added, but with the wrong value").
 */
export async function inspectDnsTxt(domain: string, token: string): Promise<DnsTxtStatus> {
  const expected = `${VERIFICATION_PREFIX}=${token}`;
  let sawOther = false;
  for (const name of dnsTxtNames(domain)) {
    try {
      // resolveTxt returns string[][] — each TXT record can be split into
      // multiple strings by DNS itself, so join before comparing.
      const values = (await resolveTxt(name)).map((chunks) => chunks.join(""));
      if (values.includes(expected)) return "match";
      if (values.length > 0) sawOther = true;
    } catch {
      // NXDOMAIN, no TXT records, timeout, etc. — all just mean "not here".
    }
  }
  return sawOther ? "other_txt" : "no_txt";
}

export async function checkDnsTxt(domain: string, token: string): Promise<boolean> {
  return (await inspectDnsTxt(domain, token)) === "match";
}

/** What fetching https://<domain>/.well-known/hebridescyber-verify.txt found. */
export type FileStatus = "match" | "wrong_content" | "redirect" | "missing" | "http_error" | "unreachable";

/**
 * Fetches the verification file without following redirects (an open
 * redirect must not verify someone else's domain). The host is checked
 * against private and reserved addresses first: the domain is whatever the
 * user typed, and the reason a check failed is shown back to them, which
 * would otherwise let it probe internal hosts.
 */
export async function inspectFile(domain: string, token: string): Promise<FileStatus> {
  try {
    await validateNoSsrf(`https://${domain}`);
  } catch {
    return "unreachable";
  }
  try {
    const res = await fetch(`https://${domain}${WELL_KNOWN_PATH}`, {
      redirect: "manual",
      signal: AbortSignal.timeout(8_000),
    });
    if (!res.ok) {
      await res.body?.cancel();
      if (res.status >= 300 && res.status < 400) return "redirect";
      return res.status === 404 ? "missing" : "http_error";
    }
    const body = (await res.text()).slice(0, 4_096);
    return body.trim() === token ? "match" : "wrong_content";
  } catch {
    return "unreachable";
  }
}

export async function checkFileVerification(domain: string, token: string): Promise<boolean> {
  return (await inspectFile(domain, token)) === "match";
}

export type VerifyResult = {
  verified: boolean;
  method: "dns" | "file" | null;
  /** Why each method did or didn't match; the file is only fetched when DNS didn't. */
  dns?: DnsTxtStatus;
  file?: FileStatus;
};

/** Runs both checks and returns which method (if any) succeeded, and why each failed. */
export async function verifyDomain(domain: string, token: string): Promise<VerifyResult> {
  const dns = await inspectDnsTxt(domain, token);
  if (dns === "match") return { verified: true, method: "dns", dns };
  const file = await inspectFile(domain, token);
  if (file === "match") return { verified: true, method: "file", dns, file };
  return { verified: false, method: null, dns, file };
}

/** Plain-English next steps for a failed check, one per method that was tried. */
export function verificationHints(domain: string, token: string, result: Pick<VerifyResult, "dns" | "file">): string[] {
  const fileUrl = `https://${domain}${WELL_KNOWN_PATH}`;
  const hints: string[] = [];
  const txtName = preferredDnsTxtName(domain);
  if (result.dns === "no_txt") {
    hints.push(`DNS: no TXT record on ${txtName} yet. New records usually show up within minutes but can take up to an hour. In your DNS provider, add it to ${txtName} itself (often shown as "@"), not a subdomain.`);
  } else if (result.dns === "other_txt") {
    hints.push(`DNS: ${txtName} has TXT records, but not the ${VERIFICATION_PREFIX} one. Check the value was copied exactly, without extra quotes, and is on ${txtName} itself.`);
  }
  const file: Record<Exclude<FileStatus, "match">, string> = {
    missing: `File: nothing at ${fileUrl} yet (it returned "not found").`,
    http_error: `File: ${fileUrl} returned an error instead of the file.`,
    redirect: `File: ${fileUrl} redirects elsewhere. It has to be served at that exact address. If your site redirects to another host (for example to www), verify that host instead.`,
    wrong_content: `File: ${fileUrl} exists but doesn't contain the token. It should contain only: ${token}`,
    unreachable: `File: we couldn't connect to https://${domain}.`,
  };
  if (result.file && result.file !== "match") hints.push(file[result.file]);
  return hints;
}
