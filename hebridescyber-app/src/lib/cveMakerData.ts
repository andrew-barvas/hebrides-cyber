// The software maker's own affected versions, for flaws NVD hasn't analysed.
//
// NVD's CVE API carries, beside NIST's own `configurations`, the `affected`
// block the CVE was published with. Whoever reported the flaw wrote it: the
// maker, or a body such as VulDB or GitHub acting for them ("the maker" below).
// Since April 2026 NIST analyses only some flaws, so for most new ones this is
// the only version data there is. cveIndexFeed.ts calls this for a CVE that
// NVD gives no versions for.
//
// WHAT WINS: NVD, for a whole CVE, as soon as it gives one version-bounded
// criterion. Its names are the ones we look up, and a person has checked it.
// The two are never mixed for one CVE: they often name one program differently,
// so a fix NVD recorded could be contradicted by a row we can't pair it with.
//
// WHAT CAN'T BE READ IS "NOT KNOWN". Anything outside the forms below becomes an
// `uncertain` row, which a lookup reports as undetermined for the versions it
// covers. It is never dropped, because a dropped row reads as "no flaws".
//   - version + lessThan / lessThanOrEqual, including "*" and "4.*" ends
//   - one version on its own, or Oracle's "8.4.0-8.4.13"
//   - GitHub's comparators: ">= 1.0, < 2.3"
//   - `changes` inside a range, when they are in order
//   - `defaultStatus`: "affected" means every version not listed as unaffected.
//     "unknown" means just that, except where a range says what is fixed:
//     "before 26.8.2" does for 26.8.2 and later. Left out, it is read as
//     "unaffected" when affected versions are listed, as other readers do.
// Git commits can't be compared with a version, so a product that gives only
// commits is "not known".
import { compareVersions, isOrderableVersion, normaliseCpeComponent, parseCpe, type CpePart, type CveMatchRow } from "./cveIndex";

// ---- The record's shape (only what we read) --------------------------------------------

type AffectedVersion = {
  version?: string;
  status?: string;
  versionType?: string;
  lessThan?: string;
  lessThanOrEqual?: string;
  changes?: Array<{ at?: string; status?: string }>;
};
type AffectedProduct = {
  vendor?: string;
  product?: string;
  platforms?: string[];
  cpes?: string[];
  defaultStatus?: string;
  versions?: AffectedVersion[];
};
export type NvdAffected = { source?: string; affectedData?: AffectedProduct[] };

type MakerRow = Omit<CveMatchRow, "cve_id">;

// ---- Names ----------------------------------------------------------------------------

type Target = { part: CpePart | null; vendor: string; product: string };
type MakerProduct = { vendor: RegExp; product: RegExp; to: string[] };

/**
 * What makers call the programs we look up, where lowercasing the name and
 * joining it with "_" doesn't already give NVD's ("AnyDesk AnyDesk" does).
 * Each was read from a real record on 2027-01-02 and the NVD name from
 * CPE_PRODUCTS, Kit Watch's catalogue or nmap's CPEs; add only with the same
 * check, and raise MAKER_DATA_VERSION. "$1" is the product pattern's group.
 */
const MAKER_PRODUCTS: MakerProduct[] = [
  // Programs on computers (deviceAgent/matching.ts).
  { vendor: /^teamviewer$/i, product: /^(?:teamviewer\s+)?(?:full client|host|remote|tensor|one)(?:$|,| v\d| \()/i, to: ["a:teamviewer:teamviewer"] },
  { vendor: /^wireshark foundation$/i, product: /^wireshark$/i, to: ["a:wireshark:wireshark"] },
  { vendor: /^the document foundation$/i, product: /^libreoffice$/i, to: ["a:libreoffice:libreoffice"] },
  { vendor: /^videolan$/i, product: /^vlc(?: media player)?$/i, to: ["a:videolan:vlc_media_player"] },
  { vendor: /^nodejs$/i, product: /^node(?:\.js)?$/i, to: ["a:nodejs:node.js"] },
  { vendor: /^(?:git-for-windows|microsoft corporation|git)$/i, product: /^git$/i, to: ["a:git-scm:git"] },
  { vendor: /^mcmilk$/i, product: /^7-zip$/i, to: ["a:7-zip:7-zip"] },
  { vendor: /^microsoft$/i, product: /^microsoft edge (?:\(chromium-based\)(?: extended stable)?|for (?:windows|mac|linux))$/i, to: ["a:microsoft:edge_chromium"] },
  // Services a website scan identifies, under the names nmap gives them.
  { vendor: /^f5$/i, product: /^nginx open source$/i, to: ["a:f5:nginx"] },
  { vendor: /^apache(?: software foundation)?$/i, product: /^apache http server$/i, to: ["a:apache:http_server"] },
  { vendor: /^apache(?: software foundation)?$/i, product: /^apache tomcat$/i, to: ["a:apache:tomcat"] },
  { vendor: /^oracle(?: corporation)?$/i, product: /^mysql server$/i, to: ["a:oracle:mysql"] },
  { vendor: /^mariadb$/i, product: /^(?:mariadb )?server$/i, to: ["a:mariadb:mariadb"] },
  { vendor: /^(?:n\/a|postgresql|postgresql global development group)$/i, product: /^postgresql$/i, to: ["a:postgresql:postgresql"] },
  { vendor: /^mongodb(?:,? inc\.?)?$/i, product: /^mongodb server$/i, to: ["a:mongodb:mongodb"] },
  { vendor: /^(?:n\/a|proftpd project)$/i, product: /^proftpd$/i, to: ["a:proftpd:proftpd"] },
  { vendor: /^open-xchange gmbh$/i, product: /^ox dovecot ce$/i, to: ["a:dovecot:dovecot"] },
  { vendor: /^openssl projects?$/i, product: /^openssl(?: library)?$/i, to: ["a:openssl:openssl"] },
  { vendor: /^isc$/i, product: /^bind 9$/i, to: ["a:isc:bind"] },
  { vendor: /^php group$/i, product: /^php$/i, to: ["a:php:php"] },
  // Office kit (kitWatch/catalogue.ts).
  { vendor: /^cisco$/i, product: /^cisco (?:secure firewall )?adaptive security appliance \(asa\) software$/i, to: ["o:cisco:adaptive_security_appliance_software"] },
  { vendor: /^cisco$/i, product: /^cisco (?:secure firewall|firepower) threat defense (?:\(ftd\) )?software$/i, to: ["a:cisco:firepower_threat_defense"] },
  { vendor: /^cisco$/i, product: /^cisco ios xe software$/i, to: ["o:cisco:ios_xe"] },
  { vendor: /^(?:citrix|netscaler|citrix netscaler|cloud software group)$/i, product: /^(?:netscaler )?adc$/i, to: ["a:citrix:netscaler_application_delivery_controller"] },
  { vendor: /^(?:citrix|netscaler|citrix netscaler|cloud software group)$/i, product: /^(?:netscaler )?gateway$/i, to: ["a:citrix:netscaler_gateway"] },
  { vendor: /^palo alto networks$/i, product: /^pan-os$/i, to: ["o:paloaltonetworks:pan-os"] },
  { vendor: /^palo alto networks$/i, product: /^globalprotect(?: app)?$/i, to: ["a:paloaltonetworks:globalprotect"] },
  { vendor: /^sophos$/i, product: /^sophos firewall$/i, to: ["o:sophos:sfos"] },
  { vendor: /^watchguard$/i, product: /^fireware os$/i, to: ["o:watchguard:fireware"] },
  { vendor: /^synology$/i, product: /^diskstation manager \(dsm\)$/i, to: ["o:synology:diskstation_manager"] },
  { vendor: /^qnap systems inc\.$/i, product: /^qts$/i, to: ["o:qnap:qts"] },
  { vendor: /^qnap systems inc\.$/i, product: /^quts hero$/i, to: ["o:qnap:quts_hero"] },
  { vendor: /^apple$/i, product: /^ios and ipados$/i, to: ["o:apple:iphone_os", "o:apple:ipados"] },
  { vendor: /^microsoft$/i, product: /^windows 11 version (\d\dh\d)$/i, to: ["o:microsoft:windows_11_$1"] },
  { vendor: /^microsoft$/i, product: /^windows 10 version (\d{4}|\d\dh\d)$/i, to: ["o:microsoft:windows_10_$1"] },
  { vendor: /^veeam$/i, product: /^backup and replication$/i, to: ["a:veeam:veeam_backup_&_replication"] },
  { vendor: /^draytek(?: corporation)?$/i, product: /^vigor\s?(\d{3,4}[a-z0-9]*)$/i, to: ["o:draytek:vigor$1_firmware"] },
  { vendor: /^netgear$/i, product: /^([a-z]{1,6}\d{2,5}[a-z0-9]*)$/i, to: ["o:netgear:$1_firmware"] },
  { vendor: /^tp-link systems? inc\.$/i, product: /^(archer [a-z]{1,3}\d{1,5}[a-z0-9]*|tl-[a-z]{2,5}\d{2,5}[a-z0-9]*)(?: \([a-z]{2}\))?(?: v[\d.]+)?$/i, to: ["o:tp-link:$1_firmware"] },
];

const nameOf = (raw: string) => raw.trim().toLowerCase().replace(/:/g, "").replace(/\s+/g, "_");
const isNamed = (raw: string | undefined): raw is string => typeof raw === "string" && raw.trim() !== "" && !/^(n\/a|unknown|unspecified|-)$/i.test(raw.trim());

/** The vendor:product names a record's product is stored under, and any product line its CPE fixes. */
function targetsOf(d: AffectedProduct): Array<Target & { line: string | null }> {
  const out = new Map<string, Target & { line: string | null }>();
  const add = (t: Target & { line: string | null }) => out.set([t.part, t.vendor, t.product, t.line].join("|"), t);
  const vendor = d.vendor?.trim() ?? "";
  const product = d.product?.trim() ?? "";
  for (const m of MAKER_PRODUCTS) {
    const hit = m.vendor.test(vendor) ? m.product.exec(product) : null;
    if (!hit) continue;
    for (const to of m.to) {
      const [part, v, p] = to.replace("$1", nameOf(hit[1] ?? "")).split(":");
      add({ part: part as CpePart, vendor: v, product: p, line: null });
    }
    break;
  }
  for (const raw of Array.isArray(d.cpes) ? d.cpes : []) {
    const cpe = typeof raw === "string" ? parseCpe(raw) : null;
    if (cpe) add({ part: cpe.part, vendor: cpe.vendor, product: cpe.product, line: cpe.version });
  }
  if (out.size === 0 && isNamed(vendor) && isNamed(product)) add({ part: null, vendor: normaliseCpeComponent(nameOf(vendor)), product: normaliseCpeComponent(nameOf(product)), line: null });
  return [...out.values()];
}

// ---- Versions --------------------------------------------------------------------------

type Bound = { v: string; inclusive: boolean } | null;
/** Null is open: no lowest, or no highest, version. */
type Range = { start: Bound; end: Bound };
const EVERYTHING: Range = { start: null, end: null };

/** Orders two bounds; null when they can't be ordered. 2.4 is before 2.4.49. */
function order(a: string, b: string): number | null {
  const forward = compareVersions(a, b);
  if (forward !== "unknown") return forward === "lt" ? -1 : forward === "gt" ? 1 : 0;
  const back = compareVersions(b, a);
  return back === "unknown" ? null : back === "lt" ? 1 : back === "gt" ? -1 : 0;
}

/** A version we can compare, or null. A long run of hex is a commit, not a version. */
function readVersion(raw: string | undefined): string | null {
  const v = (raw ?? "").trim().replace(/^(?:version\s+|v\.?\s*)(?=\d)/i, "").toLowerCase();
  if (/^(?=.*[a-f])[0-9a-f]{12,}$/.test(v)) return null;
  return isOrderableVersion(v) ? v : null;
}

const isOpenStart = (raw: string) => /^(0+(\.0+)*|\*|n\/a|unspecified)$/i.test(raw.trim());

/** "4.*" ends where 5 starts; "20.3.x" where 20.4 does. */
function endOfLine(raw: string): string | null {
  const m = /^((?:\d+\.)*)(\d+)\.[*x]$/i.exec(raw);
  return m ? `${m[1]}${Number(m[2]) + 1}` : null;
}

/** The release line a version is on: 26.2.7 is on 26.2.*. Null for a version that isn't just numbers. */
const lineOf = (v: string) => (/^\d+(?:\.\d+)+$/.test(v) ? v.replace(/\d+$/, "*") : null);

/** ">= 1.0, < 2.3": at most one bound each side. Null when it is anything else. */
function readComparators(raw: string): Range | null {
  const range: Range = { start: null, end: null };
  for (const part of raw.split(",")) {
    const m = /^\s*(>=|<=|>|<|=)\s*(\S+)\s*$/.exec(part);
    const v = m ? readVersion(m[2]) : null;
    if (!m || !v) return null;
    const bound = { v, inclusive: m[1].includes("=") };
    if (m[1] === "=") return raw.includes(",") ? null : { start: bound, end: bound };
    const side = m[1].startsWith(">") ? "start" : "end";
    if (range[side]) return null;
    range[side] = bound;
  }
  return range;
}

/**
 * Oracle's "8.4.0-8.4.13" is first to last. "14.1-73.64" is a release and its
 * build, so two versions are read as a range only when both have the same three
 * or more numbers; any other pair is null.
 */
function readPair(first: string, last: string): Range | null {
  const parts = first.split(".").length;
  return parts >= 3 && parts === last.split(".").length ? { start: { v: first, inclusive: true }, end: { v: last, inclusive: true } } : null;
}

/** Chrome writes "from X to before X" for "before X", as its descriptions say. */
const MEANS_BEFORE = new Set(["chrome-cve-admin@google.com"]);
/** Mozilla lists only the versions with the fix, and no default: every other one is affected. */
const LISTS_ONLY_FIXES = new Set(["security@mozilla.org"]);
/** Citrix has written "14.1 before 8.50" for release 14.1 before build 8.50. */
const ENDS_ARE_BUILDS = new Set(["secure@citrix.com", "50a63c94-1ea7-4568-8c11-eb79e7c5a2b5"]);
/** F5's "0.8.21 to *", beside lines with a fix, means the lines before those. */
const OPEN_MEANS_OLDER_LINES = new Set(["f5sirt@f5.com"]);
/** Apple writes every macOS fix as "from 0", for that release alone. NVD starts each at its own release. */
const isMacosPerRelease = (d: AffectedProduct, source: string) => source === "product-security@apple.com" && /^macos$/i.test(d.product?.trim() ?? "");

/** The range one entry covers, or null when it can't be read. */
function readRange(e: AffectedVersion, source: string): Range | null {
  const raw = typeof e.version === "string" ? e.version.trim() : "";
  const upTo = typeof e.lessThanOrEqual === "string";
  const end = upTo ? e.lessThanOrEqual : e.lessThan;
  if (typeof end !== "string") {
    if (/^[<>=]/.test(raw)) return ordered(readComparators(raw));
    const pair = /^(\d+(?:\.\d+)+)\s*-\s*(\d+(?:\.\d+)+)$/.exec(raw);
    if (pair) return ordered(readPair(pair[1], pair[2]));
    const past = endOfLine(raw);
    if (past) return { start: { v: raw.slice(0, -2), inclusive: true }, end: { v: past, inclusive: false } };
    const v = readVersion(raw);
    return v ? { start: { v, inclusive: true }, end: { v, inclusive: true } } : null;
  }
  let endText = end.trim().replace(upTo ? /^<=\s*/ : /^<(?!=)\s*/, "");
  if (ENDS_ARE_BUILDS.has(source) && !isOpenStart(raw) && /^\d+\.\d+$/.test(endText)) {
    if (!/^\d+\.\d+$/.test(raw)) return null;
    endText = `${raw}-${endText}`;
  }
  const nextLine = endOfLine(endText);
  const endVersion = nextLine ?? readVersion(endText);
  if (!endVersion && endText !== "*") return null;
  const endBound: Bound = endVersion ? { v: endVersion, inclusive: upTo && !nextLine } : null;
  if (isOpenStart(raw)) return { start: null, end: endBound };
  const start = readVersion(endOfLine(raw) ? raw.slice(0, -2) : raw);
  if (!start) return null;
  if (!upTo && endVersion && MEANS_BEFORE.has(source) && order(start, endVersion) === 0) return { start: null, end: endBound };
  return ordered({ start: { v: start, inclusive: true }, end: endBound });
}

/** A range that holds at least one version, or null: "from 3 to before 2" is a mistake, not "nothing". */
function ordered(r: Range | null): Range | null {
  if (!r || !r.start || !r.end) return r;
  const o = order(r.start.v, r.end.v);
  return o === -1 || (o === 0 && r.start.inclusive && r.end.inclusive) ? r : null;
}

type Status = "affected" | "unaffected" | "unknown";
type Segment = { range: Range; status: Status };
const asStatus = (s: unknown): Status | null => (s === "affected" || s === "unaffected" || s === "unknown" ? s : null);

const NOTE = /\s*\([^()]*\)$/;

/** "15.64.0 (Legacy Windows 7)" is about some installs on that line, so the whole line is "unknown". */
function readNoted(e: AffectedVersion, source: string): Segment[] | null {
  const bare = (raw: string | undefined) => raw?.trim().replace(NOTE, "");
  const range = readRange({ ...e, version: bare(e.version), lessThan: bare(e.lessThan), lessThanOrEqual: bare(e.lessThanOrEqual) }, source);
  const line = range?.end ? lineOf(range.end.v) : null;
  const past = line ? endOfLine(line) : null;
  return range && past ? [{ range: { start: range.start, end: { v: past, inclusive: false } }, status: "unknown" }] : null;
}

/**
 * Palo Alto lists the fix for each maintenance line inside one range: below the
 * lowest the version is flawed; from there to the highest, which can be past the
 * range's own end, it depends on the line. Null when `changes` isn't such a list.
 */
function readFixList(e: AffectedVersion, range: Range): Segment[] | null {
  const changes = Array.isArray(e.changes) ? e.changes : [];
  if (e.status !== "affected" || changes.length < 2 || changes.some((c) => c?.status !== "unaffected")) return null;
  let lowest: string | null = null;
  let end = range.end;
  for (const c of changes) {
    const at = readVersion(c.at);
    const low = at && lowest ? order(at, lowest) : -1;
    const high = at && end ? order(at, end.v) : -1;
    if (!at || low === null || high === null) return null;
    if (low < 0) lowest = at;
    if (high > 0) end = { v: at, inclusive: false };
  }
  const inside = withoutAll(range, [{ start: { v: lowest!, inclusive: true }, end: null }]);
  const above = withoutAll({ start: range.start, end }, [{ start: null, end: { v: lowest!, inclusive: false } }]);
  return inside && above ? [...inside.map((r): Segment => ({ range: r, status: "affected" })), ...above.map((r): Segment => ({ range: r, status: "unknown" }))] : null;
}

/** One entry as ranges of one status each, following its `changes`. Null when it can't be read. */
function readEntry(e: AffectedVersion, source: string): Segment[] | null {
  if ([e.version, e.lessThan, e.lessThanOrEqual].some((v) => typeof v === "string" && NOTE.test(v))) return readNoted(e, source);
  const range = readRange(e, source);
  const status = asStatus(e.status);
  if (!range || !status) return null;
  const fixes = readFixList(e, range);
  if (fixes) return fixes;
  const out: Segment[] = [];
  let current: Segment = { range: { ...range }, status };
  for (const change of Array.isArray(e.changes) ? e.changes : []) {
    const at = readVersion(change?.at);
    const next = asStatus(change?.status);
    const afterStart = !at ? null : current.range.start ? order(current.range.start.v, at) : -1;
    const beforeEnd = !at ? null : range.end ? order(at, range.end.v) : -1;
    if (beforeEnd !== null && beforeEnd >= 0) continue; // says what comes after this range
    // Out of order, as when fixes are listed per release line: which versions
    // it means can't be told, so none of the range is.
    if (!at || !next || afterStart !== -1 || beforeEnd === null) return [{ range, status: "unknown" }];
    out.push({ range: { start: current.range.start, end: { v: at, inclusive: false } }, status: current.status });
    current = { range: { start: { v: at, inclusive: true }, end: range.end }, status: next };
  }
  return [...out, current];
}

/** `from` without `hole`: up to two ranges. Null when the two can't be ordered. */
function without(from: Range, hole: Range): Range[] | null {
  /** True when nothing lies in both an end and a start: the ranges don't meet. */
  const apart = (end: Bound, start: Bound): boolean | null => {
    if (!end || !start) return false;
    const o = order(end.v, start.v);
    return o === null ? null : o < 0 || (o === 0 && !(end.inclusive && start.inclusive));
  };
  const before = apart(from.end, hole.start);
  const after = apart(hole.end, from.start);
  if (before === null || after === null) return null;
  if (before || after) return [from];
  const out: Range[] = [];
  // What `from` has below the hole, then what it has above it.
  if (hole.start) {
    const o = from.start ? order(from.start.v, hole.start.v) : -1;
    if (o === null) return null;
    if (o < 0 || (o === 0 && from.start!.inclusive && !hole.start.inclusive)) out.push({ start: from.start, end: { v: hole.start.v, inclusive: !hole.start.inclusive } });
  }
  if (hole.end) {
    const o = from.end ? order(hole.end.v, from.end.v) : -1;
    if (o === null) return null;
    if (o < 0 || (o === 0 && from.end!.inclusive && !hole.end.inclusive)) out.push({ start: { v: hole.end.v, inclusive: !hole.end.inclusive }, end: from.end });
  }
  return out;
}

/**
 * What "before X" says is fixed: from the newest X up, when no range ends later
 * without a fix, and from X to the end of its line when the range starts on
 * that line ("26.2.0 before 26.2.7" says 26.2.8 is fixed, not 26.4).
 */
function fixedBy(listed: Range[]): Range[] {
  const out: Range[] = [];
  for (const { start, end } of listed) {
    const line = end && !end.inclusive ? lineOf(end.v) : null;
    if (line && start && lineOf(start.v) === line) out.push({ start: { v: end!.v, inclusive: true }, end: { v: endOfLine(line)!, inclusive: false } });
  }
  const newest = fixedFrom(listed);
  return newest ? [...out, newest] : out;
}

function fixedFrom(listed: Range[]): Range | null {
  let top: Bound = null;
  for (const { end } of listed) {
    if (!end) return null;
    const o = top ? order(end.v, top.v) : 1;
    if (o === null) return null;
    if (o > 0 || (o === 0 && end.inclusive)) top = end;
  }
  return top && !top.inclusive ? { start: { v: top.v, inclusive: true }, end: null } : null;
}

function withoutAll(from: Range, holes: Range[]): Range[] | null {
  let left = [from];
  for (const hole of holes) {
    const next: Range[] = [];
    for (const r of left) {
      const kept = without(r, hole);
      if (!kept) return null;
      next.push(...kept);
    }
    left = next;
  }
  return left;
}

/**
 * "1.0 to *" beside "2.0 before 2.0.5": the maker says both that 2.0.5 is fixed
 * and that it isn't. Certain only below the lines that have a fix; from there on,
 * what those lines don't list is `unclear`. Null when they can't be ordered.
 */
function splitOpenRanges(listed: Range[]): { certain: Range[]; unclear: Range[] } | null {
  const withFix = listed.filter((r) => r.start && r.end && !r.end.inclusive);
  const certain: Range[] = [];
  const unclear: Range[] = [];
  for (const r of listed) {
    let lowest: string | null = null;
    for (const f of r.end ? [] : withFix) {
      const inside = r.start ? order(r.start.v, f.start!.v) : -1;
      const o = lowest === null ? -1 : order(f.start!.v, lowest);
      if (inside === null || o === null) return null;
      if (inside < 0 && o < 0) lowest = f.start!.v;
    }
    if (lowest === null) {
      certain.push(r);
      continue;
    }
    certain.push({ start: r.start, end: { v: lowest, inclusive: false } });
    const rest = withoutAll({ start: { v: lowest, inclusive: true }, end: null }, withFix);
    if (!rest) return null;
    unclear.push(...rest);
  }
  return { certain, unclear };
}

/** Each "before 15.8.5" as macOS 15's own, and `unclear` for older releases with no fix listed. */
function splitMacosReleases(listed: Range[]): { certain: Range[]; unclear: Range[] } | null {
  const certain: Range[] = [];
  const releases: Range[] = [];
  let newest = 0;
  for (const r of listed) {
    if (r.start) {
      certain.push(r);
      continue;
    }
    const major = r.end ? Number.parseInt(r.end.v, 10) : NaN;
    if (!Number.isInteger(major)) return null;
    newest = Math.max(newest, major);
    certain.push({ start: { v: String(major), inclusive: true }, end: r.end });
    releases.push({ start: { v: String(major), inclusive: true }, end: { v: String(major + 1), inclusive: false } });
  }
  const unclear = newest > 0 ? withoutAll({ start: null, end: { v: String(newest), inclusive: false } }, releases) : [];
  return unclear ? { certain, unclear } : null;
}

// ---- One product ------------------------------------------------------------------------

type Verdicts = { affected: Range[]; uncertain: Range[]; commitsOnly: boolean };
const isCommit = (e: AffectedVersion) => e.versionType === "git" || e.versionType === "original_commit_for_fix";

/** Which versions one `affected` product says are flawed, and which it leaves not known. */
function readProduct(d: AffectedProduct, source: string): Verdicts {
  const entries = (Array.isArray(d.versions) ? d.versions : []).filter((e) => e && typeof e === "object");
  const comparable = entries.filter((e) => !isCommit(e));
  const byDefault = asStatus(d.defaultStatus) ?? (LISTS_ONLY_FIXES.has(source) && entries.every((e) => e.status === "unaffected") ? "affected" : null);
  if (comparable.length === 0) {
    const nothing = byDefault === "unaffected" && entries.length === 0;
    return { affected: [], uncertain: nothing ? [] : [EVERYTHING], commitsOnly: entries.length > 0 };
  }

  const read = comparable.map((e) => readEntry(e, source));
  const segments = read.flatMap((s) => s ?? []);
  const of = (status: Status) => segments.filter((s) => s.status === status).map((s) => s.range);
  const asListed = of("affected");
  const split = isMacosPerRelease(d, source) ? splitMacosReleases(asListed) : splitOpenRanges(asListed);
  const listed = split ? split.certain : [];
  const holes = of("unaffected");
  const unknown = [...of("unknown"), ...(split ? (OPEN_MEANS_OLDER_LINES.has(source) ? [] : split.unclear) : asListed)];
  const affected: Range[] = [];
  const uncertain: Range[] = [...unknown];
  if (read.some((s) => s === null)) uncertain.push(EVERYTHING);

  for (const r of listed) {
    const left = withoutAll(r, [...holes, ...unknown]);
    if (left) affected.push(...left);
    else uncertain.push(r);
  }
  // Every version the record doesn't list.
  const silent = byDefault === null && listed.length === 0;
  if (byDefault === "affected" || byDefault === "unknown" || silent) {
    // Only the fix itself listed ("22.7R2.5 is unaffected"): what came after it isn't known.
    const fixOnly = byDefault === "affected" ? holes.filter((h) => h.start && h.end && h.start.v === h.end.v).map((h): Range => ({ start: h.start, end: null })) : [];
    uncertain.push(...fixOnly.flatMap((r) => withoutAll(r, holes) ?? [r]));
    const rest = withoutAll(EVERYTHING, [...holes, ...fixOnly, ...(byDefault === "unknown" ? fixedBy(listed) : [])]);
    const bounded = rest?.every((r) => r.start || r.end);
    // "Everything" with no fix listed isn't something a version can be checked against.
    if (byDefault === "affected" && rest && bounded && !read.includes(null)) affected.push(...rest.flatMap((r) => withoutAll(r, unknown) ?? []));
    else uncertain.push(...(rest ?? [EVERYTHING]));
  }
  // "Every version is affected" names no version to compare, so it is not evidence.
  return { affected: affected.filter((r) => r.start || r.end), uncertain: [...uncertain, ...affected.filter((r) => !r.start && !r.end)], commitsOnly: false };
}

/**
 * Apple and others give each supported release line its fix as "from 0 to before
 * X". Read one by one, 14.8.10 is "before 15.8.5" and so flawed, though it is the
 * fix for its line. Below the lowest fix a version is flawed whichever line it
 * is on; between the lowest and the highest it depends, so it isn't known.
 */
function splitOverlappingLines(v: Pick<Verdicts, "affected" | "uncertain">): Pick<Verdicts, "affected" | "uncertain"> {
  const fromZero = v.affected.filter((r) => !r.start && r.end);
  const rank = (a: Range, b: Range) => order(a.end!.v, b.end!.v);
  if (!fromZero.some((r) => rank(r, fromZero[0]) !== 0)) return v;
  if (fromZero.some((a) => fromZero.some((b) => rank(a, b) === null))) return { affected: v.affected.filter((r) => !fromZero.includes(r)), uncertain: [...v.uncertain, ...fromZero] };
  const sorted = [...fromZero].sort((a, b) => rank(a, b)!);
  return { affected: [...v.affected.filter((r) => !fromZero.includes(r)), sorted[0]], uncertain: [...v.uncertain, sorted[sorted.length - 1]] };
}

// ---- Rows -------------------------------------------------------------------------------

const LABEL_MAX = 120;

/** True when a CPE's version is in the product's own numbering, so names a flawed version and not a product line. */
function isOwnVersion(line: string, d: AffectedProduct, affected: Range[]): boolean {
  if ((d.versions ?? []).some((e) => e?.versionType === "rpm")) return false;
  return affected.some((r) => r.start && withoutAll({ start: { v: line, inclusive: true }, end: { v: line, inclusive: true } }, [r])?.length === 0);
}

function label(d: AffectedProduct): string {
  const vendor = isNamed(d.vendor) ? d.vendor.trim() : "";
  const product = d.product?.trim() ?? "";
  const full = vendor && !product.toLowerCase().startsWith(`${vendor.toLowerCase()} `) ? `${vendor} ${product}` : product;
  return full.length > LABEL_MAX ? `${full.slice(0, LABEL_MAX - 1)}…` : full;
}

function toRow(r: Range, base: Pick<MakerRow, "part" | "vendor" | "product" | "criteria" | "source" | "platforms">, uncertain: boolean): MakerRow {
  const exact = r.start && r.end && r.start.inclusive && r.end.inclusive && r.start.v === r.end.v ? r.start.v : null;
  return {
    part: base.part,
    vendor: base.vendor,
    product: base.product,
    exact_version: exact,
    // A maker names the base release: 8.9 covers 8.9p1, but 8.9p1 is only itself.
    any_update: exact !== null && !/p\d+$/.test(exact),
    start_including: !exact && r.start?.inclusive ? r.start.v : null,
    start_excluding: !exact && r.start && !r.start.inclusive ? r.start.v : null,
    end_including: !exact && r.end?.inclusive ? r.end.v : null,
    end_excluding: !exact && r.end && !r.end.inclusive ? r.end.v : null,
    conditional: false,
    criteria: base.criteria,
    source: base.source,
    ...(base.platforms ? { platforms: base.platforms } : {}),
    ...(uncertain ? { uncertain: true as const } : {}),
  };
}

/** Every row a CVE's `affected` blocks give, for a CVE NVD has no versions for. */
export function makerCriteria(affected: NvdAffected[] | undefined): MakerRow[] {
  type Group = { base: Parameters<typeof toRow>[1]; affected: Range[]; uncertain: Range[] };
  const groups = new Map<string, Group>();
  const readable = new Set<string>();
  const commitsOnly: Array<{ key: string; name: string; group: () => Group }> = [];

  for (const block of Array.isArray(affected) ? affected : []) {
    const source = typeof block?.source === "string" ? block.source : "";
    for (const d of Array.isArray(block?.affectedData) ? block.affectedData : []) {
      if (!d || typeof d !== "object") continue;
      const targets = targetsOf(d);
      if (targets.length === 0) continue;
      const verdicts = readProduct(d, source);
      const platforms = Array.isArray(d.platforms) ? d.platforms.filter((p): p is string => typeof p === "string" && p.trim() !== "") : [];
      const ownVersions = targets.some((t) => t.line && isOwnVersion(t.line, d, verdicts.affected));
      for (const t of targets) {
        const name = `${t.vendor}:${t.product}`;
        const key = [name, t.part, source, [...platforms].sort().join(",")].join("|");
        const group = () => {
          let g = groups.get(key);
          if (!g) groups.set(key, (g = { base: { part: t.part, vendor: t.vendor, product: t.product, criteria: label(d), source, ...(platforms.length > 0 ? { platforms } : {}) }, affected: [], uncertain: [] }));
          return g;
        };
        if (t.line && !ownVersions) {
          // The CPE names the release ("enterprise_linux:9"), so `versions` are
          // the package's, which the release can't be compared with.
          if (verdicts.affected.length + verdicts.uncertain.length > 0) group().uncertain.push({ start: { v: t.line, inclusive: true }, end: { v: t.line, inclusive: true } });
        } else if (verdicts.commitsOnly) {
          commitsOnly.push({ key, name, group });
        } else {
          readable.add(name);
          if (verdicts.affected.length > 0) group().affected.push(...verdicts.affected);
          if (verdicts.uncertain.length > 0) group().uncertain.push(...verdicts.uncertain);
        }
      }
    }
  }
  // Many projects list a flaw twice, by commit and by version: the versions do.
  for (const c of commitsOnly) if (!readable.has(c.name)) c.group().uncertain.push(EVERYTHING);

  const out = new Map<string, MakerRow>();
  for (const g of groups.values()) {
    const v = splitOverlappingLines(g);
    for (const [ranges, uncertain] of [[v.affected, false], [v.uncertain, true]] as const) {
      for (const r of ranges) {
        const row = toRow(r, g.base, uncertain);
        out.set(JSON.stringify(row), row);
      }
    }
  }
  return [...out.values()];
}
