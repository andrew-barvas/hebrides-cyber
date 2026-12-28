// Which entries on the automatic list (publicVulns.ts) name something an
// account runs (docs/THREAT-WATCH.md §3.8). Pure.
//
// The entries aren't checked by a person and have no match rules, so this
// compares names and versions and says only what that can show: "behind" (older
// than a version with the fix, or one the maker lists), or "check". One that
// has the fix is counted and left out. Nothing here ever says "not affected".
import { compareToBound, parseVersion, productLabel, type ParsedVersion, type VersionComparison } from "../emergingThreats";
import { MAX_FIXES } from "./advisoryFeeds";
import type { AssetFacts, DeviceFacts } from "./assets";
import { phraseMatch } from "./engine";
import { UNNAMED_PRODUCT, type PublicVuln } from "./publicVulns";
import type { AssetKind } from "./reasons";

export type OwnedAsset = { kind: AssetKind; label: string; facts: AssetFacts };
/** `fixedIn` is null when the maker lists the version as affected without saying which one has the fix. */
export type OwnedMatchAsset = { kind: AssetKind; label: string; software: string; version: string | null; state: "behind" | "check"; fixedIn: string | null };
export type OwnedMatch = Pick<PublicVuln, "cveId" | "product" | "name" | "date" | "exploited" | "ransomware"> & { state: "behind" | "check"; assets: OwnedMatchAsset[]; assetTotal: number };
export type OwnedMatches = { matches: OwnedMatch[]; total: number; /** Entries where everything we matched has the fix. */ withFix: number };

export const MAX_MATCHES = 50;
const MAX_ASSETS = 10;

// ---- What the account runs ------------------------------------------------------------

type Software = { asset: OwnedAsset; name: string; version: string | null; /** Its version can't be compared: a distribution's own numbering, or a long-support release. */ unsure: boolean; /** From a device's list, which names companion software after the main product. */ listed?: boolean };

/** Names scanners use, as makers and CISA write them. */
const OBSERVED_NAME: Record<string, string> = { "Apache httpd": "Apache HTTP Server", "Microsoft IIS httpd": "Microsoft IIS" };
/** Long-support releases have their own fixed versions, and NetScaler's maker gives a build without its release line. */
const OWN_NUMBERING = /\b(?:ESR|LTSC?|LTSB|NetScaler)\b/i;

function softwareOn(asset: OwnedAsset): Software[] {
  const { web, service, kit, device } = asset.facts;
  const one = (name: string, version: string | null, unsure = false): Software => ({ asset, name, version: version || null, unsure: unsure || OWN_NUMBERING.test(name) });
  return [
    ...(web ?? []).map((w) => one(productLabel(w.tech), w.version, w.packagedBy !== null)),
    ...(service?.product ? [one(OBSERVED_NAME[service.product] ?? service.product, service.version)] : []),
    ...(kit ? [one(kit.product, kit.version)] : []),
    ...(device?.software ?? []).map((s) => ({ ...one(s.name, s.version, device?.osFamily === "linux"), listed: true })),
    ...(device?.osFamily === "macos" ? [one("Apple macOS", device.osVersion)] : []),
  ];
}

// ---- What an entry names ----------------------------------------------------------------

/** `open`: a range whose end isn't stated in a form we can use. */
type Line = { name: string; before?: string; from?: string; to?: string; exact?: string; open?: boolean };

/** "FortiWeb 8.0.2 to 8.0.5" → name and versions. Only the wordings advisoryFeeds.ts and nvdFeed.ts write. */
function parseLine(line: string): Line {
  // A maker's own comparison: "Confluence < 8.5.4".
  const compared = /^(.+?)\s*[<>]/.exec(line);
  if (compared) return { name: compared[1], open: true };
  const before = /^(.+?) before (\S+)$/.exec(line);
  if (before) return { name: before[1], before: before[2] };
  const from = /^(.+?) from (\d\S*)$/.exec(line);
  if (from) return { name: from[1], open: true };
  const upTo = /^(.+?) up to (\S+)$/.exec(line);
  if (upTo) return { name: upTo[1], to: upTo[2] };
  const span = /^(.+?) (\d\S*) to (\d\S*)$/.exec(line);
  if (span) return { name: span[1], from: span[2], to: span[3] };
  // A bare number is part of the name: "Microsoft SharePoint Server 2019".
  const exact = /^(.+?) (?:Version (\d\S*)|(\d+\.\S*))$/i.exec(line);
  if (exact) return { name: exact[1], exact: exact[2] ?? exact[3] };
  return { name: line };
}

/** "Microsoft Word 2016 (64-bit edition)" and "… for x64-based Systems" are the product without them. */
const plainName = (name: string) => name.replace(/ (?:installed on|for (?:32|64|x64|ARM64|x86|Mac)\b).*$/i, "").replace(/ \((?:32|64)-bit[^)]*\)$/i, "").replace(/ \(Chromium-based\)$/i, "").replace(/ Software$/i, "").trim();
const isWindows = (name: string) => /^(?:Microsoft )?Windows\b/i.test(name);

function namesIn(v: PublicVuln, lines: Line[]): string[] {
  const named = [...lines.map((l) => l.name), ...v.vendorFacts.flatMap((f) => f.fixes.flatMap((x) => x.products))];
  // The label for several products ("X, Y and 2 more") isn't itself a product.
  if (v.product !== UNNAMED_PRODUCT && !/\bmultiple\b/i.test(v.product) && !/, | and \d+ more$/.test(v.product)) named.push(v.product);
  // CISA files a browser engine's flaws under the engine.
  if (/^Google Chromium\b/i.test(v.product)) named.push("Google Chrome", "Microsoft Edge");
  return [...new Set(named.map(plainName))].filter(Boolean);
}

/** Whether installed software is this product: the maker's full name for it, or its short name with the maker's beside it. */
function sameProduct(software: string, product: string, vendor: string | null): boolean {
  if (phraseMatch(software, product)) return true;
  const short = vendor && product.toLowerCase().startsWith(`${vendor.toLowerCase()} `) ? product.slice(vendor.length + 1) : null;
  if (!short) return false;
  // "Apple iOS and iPadOS" is two products.
  return short.split(/ and /i).some((one) => one.trim().toLowerCase() === software.trim().toLowerCase() || (phraseMatch(software, one) && phraseMatch(software, vendor!)));
}

const words = (s: string) => s.toLowerCase().split(/[^a-z0-9.]+/).filter(Boolean);
/** What a name may add and still be the product itself: a version, a language, how it was built or installed. */
const SAME_THING = /^(?:v?\d[\d.]*|[a-z]{1,2}|x64|x86|arm64|amd64|bit|user|system|version|edition|for|business|enterprise|standard|professional|pro|plus|home|stable)$/;
const UPDATER = /^(?:updater?|maintenance|installer|setup)$/;

/** "Microsoft Edge Update" and "SQL Server 2019 T-SQL Language Service" have versions of their own. */
function companion(software: string, products: Iterable<string>, vendor: string | null): "no" | "maybe" | "updater" {
  const known = new Set([...products, vendor ?? ""].flatMap(words));
  const extra = words(software).filter((w) => !known.has(w));
  if (extra.some((w) => UPDATER.test(w))) return "updater";
  return extra.every((w) => SAME_THING.test(w)) ? "no" : "maybe";
}

// ---- Versions -----------------------------------------------------------------------------

type Verdict = { state: "behind" | "check"; fixedIn: string | null } | { state: "has_fix" };
const CHECK: Verdict = { state: "check", fixedIn: null };

/**
 * compareToBound(), except that a suffix is never read as a pre-release: a
 * maker's "11.2.4-h4" is a hotfix that comes after 11.2.4.
 */
function order(installed: ParsedVersion, raw: string): VersionComparison {
  const bound = parseVersion(raw);
  if (!bound) return "unknown";
  const numbers = compareToBound({ ...installed, pre: null }, { ...bound, pre: null });
  if ((numbers === "eq" || numbers === "ge") && installed.pre !== bound.pre) return "unknown";
  return numbers;
}

/** Where a version sits against the versions with the fix, one for each release line. */
function againstFixes(installed: ParsedVersion, fixes: string[]): Verdict {
  const compared = fixes.map((raw) => ({ raw, v: parseVersion(raw), cmp: order(installed, raw) }));
  const settle = (list: typeof compared): Verdict | null => {
    if (list.length === 0 || list.some((f) => f.cmp === "unknown")) return null;
    if (list.every((f) => f.cmp !== "lt")) return { state: "has_fix" };
    if (!list.every((f) => f.cmp === "lt")) return null;
    const nearest = list.reduce((a, b) => (compareToBound(a.v!, b.v!) === "gt" ? b : a));
    return { state: "behind", fixedIn: nearest.raw };
  };
  const line = (parts: number) => compared.filter((f) => f.v && installed.nums.length >= parts && installed.nums.slice(0, parts).every((n, i) => f.v!.nums[i] === n));
  const major = settle(line(1));
  // 9.4 isn't fixed because 9.1.2 is, when the next fix is in 10.0.
  return settle(line(2)) ?? (major?.state === "behind" ? major : null) ?? settle(compared) ?? CHECK;
}

/** Against one line's own versions: one of them, later than all of them, or neither. */
function againstLine(installed: ParsedVersion, l: Line): "in" | "after" | "unclear" {
  const end = order(installed, (l.exact ?? l.to)!);
  if (end === "gt") {
    // "8.0" can mean all of 8.0.
    const whole = l.exact ? parseVersion(l.exact)!.nums : [];
    return whole.length > 0 && whole.length < 3 && whole.every((n, i) => installed.nums[i] === n) ? "unclear" : "after";
  }
  if (l.exact !== undefined) return end === "eq" ? "in" : "unclear";
  const start = l.from === undefined ? "gt" : order(installed, l.from);
  return (end === "lt" || end === "eq") && (start === "eq" || start === "gt" || start === "ge") ? "in" : "unclear";
}

function versionVerdict(v: PublicVuln, s: Software, lines: Line[], isIt: (name: string) => boolean): Verdict {
  const installed = s.version && !s.unsure ? parseVersion(s.version) : null;
  if (!installed) return CHECK;
  const own = lines.filter((l) => isIt(plainName(l.name)));
  const ranges = own.filter((l) => l.exact !== undefined || l.to !== undefined).map((l) => againstLine(installed, l));
  if (ranges.includes("in")) return { state: "behind", fixedIn: null };

  // Having the fix is only said of a version later than everything the maker lists, and only when we hold all of it.
  const cutShort = v.vendorFacts.some((f) => f.affectedTotal > f.affected.length || f.fixes.length >= MAX_FIXES);
  const later = !cutShort && !own.some((l) => l.open) && ranges.every((r) => r === "after");
  const fixes = [...new Set([...own.flatMap((l) => l.before ?? []), ...v.vendorFacts.flatMap((f) => f.fixes.filter((x) => x.build && x.products.some((p) => isIt(plainName(p)))).map((x) => x.build!))])];
  if (fixes.length > 0) {
    const verdict = againstFixes(installed, fixes);
    return verdict.state === "has_fix" && !later ? CHECK : verdict;
  }
  return later && ranges.length > 0 && ranges.length === own.length ? { state: "has_fix" } : CHECK;
}

/**
 * Windows: only the update for this very version of it counts. Null when the
 * maker lists none for it and it's newer than those it does. An older one may
 * be out of support, with a flaw that will never be fixed.
 */
function windowsVerdict(v: PublicVuln, device: DeviceFacts): Verdict | null {
  const fixes = v.vendorFacts.flatMap((f) => f.fixes).filter((x) => x.build && x.products.some(isWindows));
  if (fixes.length === 0) return CHECK;
  const installed = parseVersion(device.osVersion);
  if (!installed || installed.nums.length < 3) return CHECK;
  const mine = fixes.map((x) => x.build!).filter((b) => parseVersion(b)?.nums.slice(0, 3).join() === installed.nums.slice(0, 3).join());
  if (mine.length === 0) return fixes.some((x) => (parseVersion(x.build!)?.nums[2] ?? 0) > installed.nums[2]) ? CHECK : null;
  if (installed.nums.length < 4) return CHECK;
  return againstFixes(installed, mine);
}

// ---- The list -------------------------------------------------------------------------------

/** `covered`: CVEs in a threat on the board, which has its own checked answer. */
export function matchOwned(vulns: readonly PublicVuln[], assets: readonly OwnedAsset[], covered: ReadonlySet<string> = new Set()): OwnedMatches {
  const software = assets.flatMap(softwareOn);
  // Many devices run the same thing: each name is compared once.
  const byName = new Map<string, Software[]>();
  for (const s of software) byName.set(s.name, [...(byName.get(s.name) ?? []), s]);
  const windows = assets.filter((a) => a.facts.device?.osFamily === "windows");

  const matches: OwnedMatch[] = [];
  let withFix = 0;
  for (const v of vulns) {
    if (covered.has(v.cveId)) continue;
    const lines = v.vendorFacts.flatMap((f) => f.affected).map(parseLine);
    const products = namesIn(v, lines);
    const found: OwnedMatchAsset[] = [];
    let fixed = false;
    const add = (asset: OwnedAsset, name: string, version: string | null, verdict: Verdict | null) => {
      if (verdict?.state === "has_fix") fixed = true;
      else if (verdict) found.push({ kind: asset.kind, label: asset.label, software: name, version, ...verdict });
    };
    const others = products.filter((p) => !isWindows(p));
    for (const [name, list] of byName) {
      const mine = new Set(others.filter((p) => sameProduct(name, p, v.vendor)));
      if (mine.size === 0) continue;
      const extra = companion(name, mine, v.vendor);
      for (const s of list) {
        if (s.listed && extra === "updater") continue;
        add(s.asset, name, s.version, versionVerdict(v, s.listed && extra === "maybe" ? { ...s, unsure: true } : s, lines, (n) => mine.has(n)));
      }
    }
    if (products.some(isWindows)) for (const a of windows) add(a, a.facts.device!.osName || "Windows", a.facts.device!.osVersion || null, windowsVerdict(v, a.facts.device!));

    if (found.length === 0) {
      if (fixed) withFix++;
      continue;
    }
    found.sort((a, b) => Number(b.state === "behind") - Number(a.state === "behind"));
    matches.push({ cveId: v.cveId, product: v.product, name: v.name, date: v.date, exploited: v.exploited, ransomware: v.ransomware, state: found[0].state, assets: found.slice(0, MAX_ASSETS), assetTotal: found.length });
  }
  matches.sort((a, b) => Number(b.state === "behind") - Number(a.state === "behind") || Number(b.exploited) - Number(a.exploited) || b.date.localeCompare(a.date) || b.cveId.localeCompare(a.cveId));
  return { matches: matches.slice(0, MAX_MATCHES), total: matches.length, withFix };
}
