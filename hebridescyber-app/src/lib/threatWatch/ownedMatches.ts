// Which entries on the automatic list (publicVulns.ts) name something an
// account runs (docs/THREAT-WATCH.md §3.8). Pure.
//
// The entries aren't checked by a person and have no match rules, so this
// compares names and versions and says only what that can show: "behind" (older
// than a version with the fix, or one the maker lists), or "check". One that
// has the fix is counted and left out. Nothing here ever says "not affected".
import { compareToBound, parseVersion, productLabel, versionInRange, type ParsedVersion } from "../emergingThreats";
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

type Software = { asset: OwnedAsset; name: string; version: string | null; /** Its version can't be compared: a distribution's own numbering, or a long-support release. */ unsure: boolean };

/** Names scanners use, as makers and CISA write them. */
const OBSERVED_NAME: Record<string, string> = { "Apache httpd": "Apache HTTP Server", "Microsoft IIS httpd": "Microsoft IIS" };
const LONG_SUPPORT = /\b(?:ESR|LTSC?|LTSB)\b/i;

function softwareOn(asset: OwnedAsset): Software[] {
  const { web, service, kit, device } = asset.facts;
  const one = (name: string, version: string | null, unsure = false): Software => ({ asset, name, version: version || null, unsure: unsure || LONG_SUPPORT.test(name) });
  return [
    ...(web ?? []).map((w) => one(productLabel(w.tech), w.version, w.packagedBy !== null)),
    ...(service?.product ? [one(OBSERVED_NAME[service.product] ?? service.product, service.version)] : []),
    ...(kit ? [one(kit.product, kit.version)] : []),
    ...(device?.software ?? []).map((s) => one(s.name, s.version, device?.osFamily === "linux")),
    ...(device?.osFamily === "macos" ? [one("Apple macOS", device.osVersion)] : []),
  ];
}

// ---- What an entry names ----------------------------------------------------------------

type Line = { name: string; before?: string; from?: string; to?: string; exact?: string };

/** "FortiWeb 8.0.2 to 8.0.5" → name and versions. Only the wordings advisoryFeeds.ts and nvdFeed.ts write. */
function parseLine(line: string): Line {
  const m = /^(.+?) before (\S+)$/.exec(line);
  if (m) return { name: m[1], before: m[2] };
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
  return short.trim().toLowerCase() === software.trim().toLowerCase() || (phraseMatch(software, short) && phraseMatch(software, vendor!));
}

// ---- Versions -----------------------------------------------------------------------------

type Verdict = { state: "behind" | "check"; fixedIn: string | null } | { state: "has_fix" };
const CHECK: Verdict = { state: "check", fixedIn: null };

/** Where a version sits against the versions with the fix, one for each release line. */
function againstFixes(installed: ParsedVersion, fixes: string[]): Verdict {
  const compared = fixes.map((raw) => ({ raw, v: parseVersion(raw) })).map((f) => ({ ...f, cmp: f.v ? compareToBound(installed, f.v) : ("unknown" as const) }));
  const settle = (list: typeof compared): Verdict | null => {
    if (list.length === 0 || list.some((f) => f.cmp === "unknown")) return null;
    if (list.every((f) => f.cmp !== "lt")) return { state: "has_fix" };
    if (!list.every((f) => f.cmp === "lt")) return null;
    const nearest = list.reduce((a, b) => (compareToBound(a.v!, b.v!) === "gt" ? b : a));
    return { state: "behind", fixedIn: nearest.raw };
  };
  const line = (parts: number) => compared.filter((f) => f.v && installed.nums.length >= parts && installed.nums.slice(0, parts).every((n, i) => f.v!.nums[i] === n));
  return settle(line(2)) ?? settle(line(1)) ?? settle(compared) ?? CHECK;
}

function versionVerdict(v: PublicVuln, s: Software, lines: Line[], isIt: (name: string) => boolean): Verdict {
  const installed = s.version && !s.unsure ? parseVersion(s.version) : null;
  if (!installed) return CHECK;
  const own = lines.filter((l) => isIt(plainName(l.name)));
  let unclear = false;
  let compared = 0;
  for (const l of own) {
    if (l.exact === undefined && l.to === undefined) continue;
    const range = l.exact !== undefined ? { exact: l.exact } : { ...(l.from ? { startIncluding: l.from } : {}), endIncluding: l.to };
    const verdict = versionInRange(s.version!, { source: "nvd", ...range });
    if (verdict === "in") return { state: "behind", fixedIn: null };
    // "8.0" can mean all of 8.0.
    const whole = l.exact ? parseVersion(l.exact)?.nums : undefined;
    if (verdict !== "out" || (whole && whole.length < 3 && whole.every((n, i) => installed.nums[i] === n))) unclear = true;
    compared++;
  }
  const fixes = [...new Set([...own.flatMap((l) => l.before ?? []), ...v.vendorFacts.flatMap((f) => f.fixes.filter((x) => x.build && x.products.some((p) => isIt(plainName(p)))).map((x) => x.build!))])];
  if (fixes.length > 0) {
    const verdict = againstFixes(installed, fixes);
    return verdict.state === "has_fix" && unclear ? CHECK : verdict;
  }
  const whole = v.vendorFacts.every((f) => f.affectedTotal <= f.affected.length);
  return compared > 0 && !unclear && whole ? { state: "has_fix" } : CHECK;
}

/** Windows: only the update for this very version of it counts. Null when the maker lists none for it. */
function windowsVerdict(v: PublicVuln, device: DeviceFacts): Verdict | null {
  const fixes = v.vendorFacts.flatMap((f) => f.fixes).filter((x) => x.build && x.products.some(isWindows));
  if (fixes.length === 0) return CHECK;
  const installed = parseVersion(device.osVersion);
  if (!installed || installed.nums.length < 3) return CHECK;
  const mine = fixes.map((x) => x.build!).filter((b) => parseVersion(b)?.nums.slice(0, 3).join() === installed.nums.slice(0, 3).join());
  if (mine.length === 0) return null;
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
      for (const s of list) add(s.asset, name, s.version, versionVerdict(v, s, lines, (n) => mine.has(n)));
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
