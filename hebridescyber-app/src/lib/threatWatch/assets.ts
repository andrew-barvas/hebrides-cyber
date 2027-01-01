// Threat Watch observations (docs/THREAT-WATCH.md §4.2, §5.1): what the
// engine evaluates, one ObservedAsset per thing we can assess. Pure: the
// loaders in runner.ts read the rows, these turn them into assets.
//
//   web_host   a website host, from its latest completed scan's fingerprint
//              and web-app probes (techInventory.ts, as E-68 reads them)
//   service    host:port/proto, from that scan's nmap service detection
//   kit_item   kit:<uuid>, a Kit Watch item with the version the customer gave
//   device     device:<uuid>, the device agent's latest inventory
//
// Each asset carries the health of the source it came from. A failed or stale
// source never becomes "nothing found": the engine turns it into Couldn't
// check (rule 7).
//
// PHASE 4 CONTRACT. DeviceFacts' optional dotnet/java/httpSys/iis/cpu blocks
// are what the agent's phase 4 collectors fill. readDeviceFacts() reads them
// from the stored inventory's `facts` object (snake_case keys, below); until
// an agent sends them they are absent, and rules that need them answer
// Couldn't check ("the agent doesn't report .NET updates yet").
import { createHash } from "node:crypto";
import { parseVersion } from "../emergingThreats";
import { LIBRARY_NAMES } from "../scanners/osv";
import { collectTechInventory } from "../scanners/techInventory";
import type { FingerprintResult } from "../scanners/fingerprint";
import type { WebAppResult } from "../scanners/webapp";
import type { NmapPort } from "../../worker/tools/nmap";
import { catalogueEntry, normaliseVersion } from "../kitWatch/catalogue";
import { kitItemName, type KitItem } from "../kitWatch/evaluate";
import type { AssetKind } from "./reasons";

export type WebFact = { tech: string; version: string | null; packagedBy: string | null };
export type ServiceFact = { port: number; protocol: string; service: string; product: string | null; version: string | null };
export type KitFact = { catalogueId: string | null; product: string; version: string | null };
export type SoftwareFact = { name: string; version: string };

export type DeviceFacts = {
  osFamily: "windows" | "macos" | "linux" | null;
  osName: string;
  osVersion: string;
  osBuild: string;
  /** False when the agent said it couldn't read the installed software list. */
  softwareChecked: boolean;
  software: SoftwareFact[];
  /** True when the device's software list was cut short to fit (stored facts only). */
  softwareTruncated?: boolean;
  /** Installed Windows updates (KB numbers, upper case). */
  hotfixes: string[];
  /** The day each was installed (YYYY-MM-DD), where Windows says. Read for the fix tracker, never stored on the asset. */
  hotfixDates?: Record<string, string>;
  // ---- Phase 4 collectors (§3.3). Absent until the agent reports them. ----
  /** Installed .NET Framework releases ("4.8.1") and .NET updates (KB numbers). */
  dotnet?: { checked: boolean; releases: string[]; updates: string[] };
  /** Java runtimes found on disk, bundled ones included. */
  java?: { checked: boolean; runtimes: Array<{ version: string; vendor: string }> };
  /** HTTP.sys driver version. */
  httpSys?: { checked: boolean; version: string | null };
  iis?: { checked: boolean; installed: boolean };
  /** CPU feature flags, lower case ("avx512vbmi"), and whether the machine is a VM (null: can't tell). */
  cpu?: { checked: boolean; features: string[]; virtualMachine?: boolean | null };
};

export type AssetFacts = { web?: WebFact[]; service?: ServiceFact; kit?: KitFact; device?: DeviceFacts };

export type SourceHealth = { state: "ok" } | { state: "error" | "stale"; note: string };

export type ObservedAsset = {
  kind: AssetKind;
  /** threat_assets.asset_key: host, host:port/proto, device:<uuid>, kit:<uuid>. */
  key: string;
  label: string;
  health: SourceHealth;
  /** When the evidence was collected (scan time, agent report time, kit edit). */
  observedAt: string | null;
  facts: AssetFacts;
  /**
   * We got an answer, but one that can show what is there and not what isn't:
   * an error page, or a host with no open port at all. Not finding something
   * then never closes an open exposure (reconcile.ts).
   */
  inconclusive?: string;
  /** Script libraries the scan couldn't decide on. Not finding one of these is a failed check of it, and says nothing about the rest of the site. */
  unreadTech?: string[];
};

export const OK: SourceHealth = { state: "ok" };
export const DAY_MS = 24 * 60 * 60 * 1000;
/** An agent silent this long is stale (as the device page shows it, patchRule.ts). */
export const DEVICE_STALE_DAYS = 7;
/** A site not scanned this long is stale (E-68's scan look-back). */
export const WEB_STALE_DAYS = 30;

const clip = (s: unknown, max: number): string => (typeof s === "string" ? s.slice(0, max) : "");

// ---- Websites and services -----------------------------------------------------------

export type StoredScanResults = {
  fingerprint?: FingerprintResult;
  webapp?: WebAppResult;
  extended?: { nmap?: { status?: string; ports?: NmapPort[]; note?: string } } | null;
} | null;

export type HostScanRow = { host: string; scanId: string; scannedAt: string; results: StoredScanResults };

export type HostObservations = {
  assets: ObservedAsset[];
  /** Hosts whose service detection failed this time: their known services are Couldn't check. */
  serviceScanFailed: string[];
  /** The service scan ended normally but found no open port: filtered or down, as likely as closed. */
  noOpenPorts: boolean;
};

const LIBRARY_CHECK = "webapp.vulnerable-js-lib";

/** The script libraries this scan can't say are gone: a script, or the list they are matched against, couldn't be read. */
function unreadLibraries(webapp: WebAppResult | undefined): string[] {
  if (!webapp) return []; // scanned before that check was kept
  const ids = Array.isArray(webapp.incompleteChecks) ? webapp.incompleteChecks : [];
  if (webapp.status !== "checked" || ids.includes(LIBRARY_CHECK)) return [...LIBRARY_NAMES];
  return ids.filter((id) => id.startsWith(`${LIBRARY_CHECK}:`)).map((id) => id.slice(LIBRARY_CHECK.length + 1));
}

/** A host's web asset and its open services, from one stored scan result. */
export function observeHost(row: HostScanRow): HostObservations {
  const assets: ObservedAsset[] = [];
  const fp = row.results?.fingerprint;
  const unreadTech = unreadLibraries(row.results?.webapp);
  const web = collectTechInventory(fp, row.results?.webapp).map((o) => ({ tech: o.tech, version: o.version, packagedBy: o.packagedBy }));
  assets.push({
    kind: "web_host",
    key: row.host,
    label: row.host,
    health: fp?.status === "checked" ? OK : { state: "error", note: `the last scan of ${row.host} couldn't read what the site runs` },
    observedAt: row.scannedAt,
    facts: { web },
    ...(fp?.status === "checked" && fp.httpStatus ? { inconclusive: `${row.host} answered the last scan with an error page (${fp.httpStatus})` } : {}),
    ...(unreadTech.length > 0 ? { unreadTech } : {}),
  });

  const nmap = row.results?.extended?.nmap;
  const serviceScanFailed: string[] = [];
  if (nmap?.status === "completed") {
    for (const p of Array.isArray(nmap.ports) ? nmap.ports : []) {
      if (!p || typeof p.port !== "number" || p.state !== "open") continue;
      const protocol = clip(p.protocol, 10) || "tcp";
      const fact: ServiceFact = {
        port: p.port,
        protocol,
        service: clip(p.service, 60),
        product: p.product ? clip(p.product, 120) : null,
        version: p.productVersion ? clip(p.productVersion, 60) : null,
      };
      assets.push({
        kind: "service",
        key: `${row.host}:${p.port}/${protocol}`,
        label: `${row.host} port ${p.port}${fact.service ? ` (${fact.service})` : ""}`.slice(0, 200),
        health: OK,
        observedAt: row.scannedAt,
        facts: { service: fact },
      });
    }
  } else if (nmap?.status === "error") {
    serviceScanFailed.push(row.host);
  }
  return { assets, serviceScanFailed, noOpenPorts: nmap?.status === "completed" && !assets.some((a) => a.kind === "service") };
}

// ---- Kit Watch ---------------------------------------------------------------------

export const kitAssetKey = (itemId: string) => `kit:${itemId}`;

export function observeKitItem(item: KitItem & { updated_at?: string | null }): ObservedAsset {
  const entry = catalogueEntry(item.catalogue_id);
  const version = entry ? normaliseVersion(entry, item.version) : item.version?.trim() || null;
  return {
    kind: "kit_item",
    key: kitAssetKey(item.id),
    label: clip(kitItemName(item), 200) || "Office kit",
    health: OK,
    observedAt: item.updated_at ?? null,
    facts: { kit: { catalogueId: item.catalogue_id, product: entry?.name ?? item.other_name ?? "", version } },
  };
}

// ---- Device agent ---------------------------------------------------------------------

export const deviceAssetKey = (deviceId: string) => `device:${deviceId}`;

const KB_RE = /^KB\d{6,8}$/;
const asKb = (raw: unknown): string | null => {
  const s = typeof raw === "string" ? raw.trim().toUpperCase() : "";
  const kb = /^\d{6,8}$/.test(s) ? `KB${s}` : s;
  return KB_RE.test(kb) ? kb : null;
};
const strings = (value: unknown, max: number, limit = 200): string[] =>
  Array.isArray(value) ? value.filter((v): v is string => typeof v === "string" && v.length > 0).map((v) => v.slice(0, max)).slice(0, limit) : [];
/**
 * A Java release file's JAVA_VERSION as a comparable version. The JDK drops
 * trailing zeros ("17.0.21" is 17.0.21.0, "21" is 21.0.0.0), so it is padded
 * to four parts: otherwise "17.0.21" couldn't be placed against a fix in
 * "17.0.21.1". Java 8's "1.8.0_392" becomes "1.8.0.392".
 */
export function javaVersion(raw: string): string {
  const v = raw.trim().replace(/^1\.(\d+)\.(\d+)_(\d+)$/, "1.$1.$2.$3");
  if (!/^\d+(\.\d+)*$/.test(v)) return v;
  const parts = v.split(".");
  if (Number(parts[0]) < 9) return v;
  while (parts.length < 4) parts.push("0");
  return parts.join(".");
}
const obj = (value: unknown): Record<string, unknown> | null => (value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : null);

/**
 * The engine's view of a stored agent inventory (inventorySchema.ts, already
 * validated on receipt). Phase 4's facts live under inventory.facts:
 *   dotnet:   { checked, releases: string[], updates: string[] }
 *   java:     { checked, runtimes: [{ version, vendor }] }
 *   http_sys: { checked, version }
 *   iis:      { checked, installed }
 *   cpu:      { checked, features: string[] }
 */
export function readDeviceFacts(inventory: unknown): DeviceFacts | null {
  const inv = obj(inventory);
  const os = obj(inv?.os);
  if (!inv || !os) return null;
  const family = os.family === "windows" || os.family === "macos" || os.family === "linux" ? os.family : null;
  const software: SoftwareFact[] = [];
  for (const s of Array.isArray(inv.software) ? inv.software : []) {
    const row = obj(s);
    if (row && typeof row.name === "string" && row.name) software.push({ name: row.name.slice(0, 200), version: clip(row.version, 100) });
  }
  const hotfixes = [...new Set((Array.isArray(inv.hotfixes) ? inv.hotfixes : []).map((h) => asKb(obj(h)?.id)).filter((k): k is string => k !== null))];
  const hotfixDates: Record<string, string> = {};
  for (const h of Array.isArray(inv.hotfixes) ? inv.hotfixes : []) {
    const row = obj(h);
    const kb = asKb(row?.id);
    if (kb && typeof row?.installed_on === "string" && /^\d{4}-\d{2}-\d{2}$/.test(row.installed_on)) hotfixDates[kb] = row.installed_on;
  }
  const facts: DeviceFacts = {
    osFamily: family,
    osName: clip(os.name, 200),
    osVersion: clip(os.version, 100),
    osBuild: clip(os.build, 100),
    softwareChecked: inv.software_checked === true,
    software,
    hotfixes,
    ...(Object.keys(hotfixDates).length > 0 ? { hotfixDates } : {}),
  };
  const extra = obj(inv.facts);
  const dotnet = obj(extra?.dotnet);
  if (dotnet) facts.dotnet = { checked: dotnet.checked === true, releases: strings(dotnet.releases, 40), updates: strings(dotnet.updates, 20).map(asKb).filter((k): k is string => k !== null) };
  const java = obj(extra?.java);
  if (java) {
    const runtimes = (Array.isArray(java.runtimes) ? java.runtimes : [])
      .map(obj)
      .filter((r): r is Record<string, unknown> => r !== null && typeof r.version === "string")
      .map((r) => ({ version: javaVersion(clip(r.version, 60)), vendor: clip(r.vendor, 80) }))
      .slice(0, 100);
    facts.java = { checked: java.checked === true, runtimes };
  }
  const httpSys = obj(extra?.http_sys);
  if (httpSys) facts.httpSys = { checked: httpSys.checked === true, version: typeof httpSys.version === "string" && httpSys.version ? httpSys.version.slice(0, 60) : null };
  const iis = obj(extra?.iis);
  if (iis) facts.iis = { checked: iis.checked === true, installed: iis.installed === true };
  const cpu = obj(extra?.cpu);
  if (cpu) {
    const vm = typeof cpu.virtual_machine === "boolean" ? cpu.virtual_machine : null;
    facts.cpu = { checked: cpu.checked === true, features: strings(cpu.features, 32, 300).map((f) => f.toLowerCase()), virtualMachine: vm };
  }
  return facts;
}

export type DeviceRow = { id: string; name: string; hostname: string | null; last_seen_at: string | null; revoked_at: string | null };

/** A device's asset, or null for a device that has never reported (nothing to assess yet). */
export function observeDevice(device: DeviceRow, inventory: { inventory: unknown; received_at: string } | null, now: Date): ObservedAsset | null {
  if (device.revoked_at || !device.last_seen_at) return null;
  const label = clip(device.name || device.hostname || "Device", 200) || "Device";
  const base = { kind: "device" as const, key: deviceAssetKey(device.id), label, observedAt: inventory?.received_at ?? device.last_seen_at };
  const facts = inventory ? readDeviceFacts(inventory.inventory) : null;
  if (!facts) return { ...base, health: { state: "error", note: `we couldn't read the last report from the agent on ${label}` }, facts: {} };
  const days = Math.floor((now.getTime() - Date.parse(device.last_seen_at)) / DAY_MS);
  if (days > DEVICE_STALE_DAYS) return { ...base, health: { state: "stale", note: `the agent on ${label} hasn't reported since ${device.last_seen_at.slice(0, 10)}` }, facts: { device: facts } };
  return { ...base, health: OK, facts: { device: facts } };
}

// ---- Stored facts ---------------------------------------------------------------------------

/** Room left for the software list in threat_assets.facts (64 KB column limit). */
const STORED_SOFTWARE_BYTES = 48_000;

/** The facts as stored on threat_assets: the software list deduplicated and cut to fit. */
export function compactFacts(facts: AssetFacts): AssetFacts {
  if (!facts.device) return facts;
  const seen = new Set<string>();
  const software: SoftwareFact[] = [];
  let bytes = 0;
  let truncated = false;
  for (const s of facts.device.software) {
    const k = `${s.name.toLowerCase()}|${s.version}`;
    if (seen.has(k)) continue;
    seen.add(k);
    bytes += s.name.length + s.version.length + 24;
    if (bytes > STORED_SOFTWARE_BYTES) {
      truncated = true;
      break;
    }
    software.push(s);
  }
  const device = { ...facts.device, software, ...(truncated ? { softwareTruncated: true } : {}) };
  delete device.hotfixDates;
  return { ...facts, device };
}

/** Stable JSON: object keys sorted, so equal facts always hash the same. */
export function stableJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(stableJson).join(",")}]`;
  if (value && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).filter(([, v]) => v !== undefined).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${stableJson(v)}`).join(",")}}`;
  }
  return JSON.stringify(value ?? null);
}

export const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

/** A stored asset seen by no source this run: its last facts, marked stale. */
export function unobservedAsset(row: { kind: AssetKind; asset_key: string; label: string; facts: unknown; last_seen_at: string | null }, note: string, state: "stale" | "error" = "stale"): ObservedAsset {
  return { kind: row.kind, key: row.asset_key, label: row.label, health: { state, note }, observedAt: row.last_seen_at, facts: (obj(row.facts) ?? {}) as AssetFacts };
}

/** True when the string is a version parseVersion() can order. */
export const isOrderable = (v: string | null | undefined): v is string => Boolean(v && parseVersion(v));
