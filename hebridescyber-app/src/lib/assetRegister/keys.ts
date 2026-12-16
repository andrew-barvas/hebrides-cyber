// Asset register identity (docs/ASSET-REGISTER.md §3.5). Every asset is
// unique on (owner, kind, asset_key). The kinds and keys are exactly Threat
// Watch's (THREAT-WATCH.md §4.2), so the two never disagree about what one
// asset is. Pure and dependency-free, so browser code can import it.

export const ASSET_KINDS = ["web_host", "service", "device", "kit_item"] as const;
export type AssetKind = (typeof ASSET_KINDS)[number];

/** Kinds phase 1 registers. `service` arrives with relations in phase 3. */
export const PHASE1_KINDS = ["web_host", "device", "kit_item"] as const satisfies readonly AssetKind[];

export function isAssetKind(value: unknown): value is AssetKind {
  return typeof value === "string" && (ASSET_KINDS as readonly string[]).includes(value);
}

export const MAX_HOSTNAME_LENGTH = 253;
export const MAX_ASSET_KEY_LENGTH = 300;
export const MAX_LABEL_LENGTH = 200;

/**
 * A hostname as the register keys it: lower case, trailing dot removed, port
 * removed, internationalised names in their ASCII (punycode) form, as
 * `new URL().hostname` gives. Accepts a bare host ("Example.COM.") or a URL
 * ("https://example.com:8443/path"). Null when it isn't a usable hostname,
 * which callers skip rather than store.
 *
 * http:// and https:// targets for one host give the same key, so they are
 * one asset.
 */
export function webHostKey(input: string | null | undefined): string | null {
  if (typeof input !== "string") return null;
  const trimmed = input.trim();
  if (!trimmed) return null;
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
  let host: string;
  try {
    host = new URL(withScheme).hostname;
  } catch {
    return null;
  }
  host = host.toLowerCase().replace(/\.+$/, "");
  // IPv6 literals keep their brackets from URL; a register key is a hostname.
  if (!host || host.startsWith("[")) return null;
  if (host.length > MAX_HOSTNAME_LENGTH) return null;
  if (!/^[a-z0-9.-]+$/.test(host) || host.startsWith(".") || host.includes("..")) return null;
  return host;
}

/** `host:port/proto`, for example `www.example.com:3389/tcp` (phase 3). */
export function serviceKey(host: string, port: number, proto: string): string | null {
  const h = webHostKey(host);
  const p = proto.toLowerCase();
  if (!h || !Number.isInteger(port) || port < 1 || port > 65535 || (p !== "tcp" && p !== "udp")) return null;
  return `${h}:${port}/${p}`;
}

export const deviceAssetKey = (deviceId: string): string => `device:${deviceId}`;
export const kitAssetKey = (itemId: string): string => `kit:${itemId}`;

/** The source row id inside a device or kit key, or null for any other key. */
export function sourceIdOfKey(kind: AssetKind, key: string): string | null {
  const prefix = kind === "device" ? "device:" : kind === "kit_item" ? "kit:" : null;
  return prefix && key.startsWith(prefix) ? key.slice(prefix.length) : null;
}

/** "web_host|www.example.com": one string per asset, for maps inside one owner. */
export const assetRef = (kind: AssetKind, key: string): string => `${kind}|${key}`;

/** Clip a label to the column limit without splitting a surrogate pair. */
export function clipLabel(label: string): string {
  const chars = Array.from(label.trim());
  return chars.length <= MAX_LABEL_LENGTH ? chars.join("") : chars.slice(0, MAX_LABEL_LENGTH - 1).join("") + "…";
}
