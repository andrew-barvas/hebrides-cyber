// Local CPE → CVE index: the lookup half. Built nightly from NVD's CVE API 2.0
// by cveIndexFeed.ts (src/scripts/sync-cve-index.ts) into object storage
// (cveIndexObjects.ts), and read here — never NVD itself, so a scan makes no
// rate-limited NVD calls however many services it finds (softwareCveDb.ts's
// per-scan NVD lookups already hit that limit).
//
// THE API (what P1-5's device patch audit reuses)
//
//   const index = createCveIndex(objectCveIndexStore(await cveIndexObjectStore(supabaseAdmin)));
//   await index.lookup({ cpe: "cpe:/a:openbsd:openssh:8.9p1" });
//   await index.lookup({ vendor: "oracle", product: "mysql", version: "8.0.35" });
//
// `lookup` answers one of:
//   - "checked": the version was compared against every indexed criterion for
//     that vendor:product. `matches` are the CVEs whose version range contains
//     it; `undetermined` are CVEs whose range the version can't be placed
//     against (a partial version, a pre-release bound, a maker's versions we
//     can't read) — neither a match nor a clean result. Only when both are
//     empty and `makerData` is true has nothing been found.
//   - "version_unknown": no version to compare. Never a CVE.
//   - "unordered_version": a version in a scheme we can't order ("r22").
//   - "error": the index is missing, never finished its first build, is stale,
//     or the read failed. Never a clean answer (CLAUDE.md rule 7).
//
// WHOSE VERSIONS. A CVE's rows are NVD's own criteria, or, when NVD gives no
// versions, the software maker's (cveMakerData.ts); never both. Each match says
// which in `reportedBy`.
//
// EVIDENCE RULES
//   - Only version-bounded criteria count: an exact version in the CPE, or at
//     least one versionStart/End bound. A criterion naming every version
//     ("*", no bounds) is not stored at all — a product-name match alone is
//     not evidence.
//   - A criterion NVD lists as vulnerable only together with something else
//     (an AND configuration: "this app on that OS") comes back with
//     `conditional: true`. Callers decide; serviceCve.ts does not report them.
//   - Versions compare token by token ("8.9p1" → 8, 9, p, 1). OpenSSH's
//     portable suffix orders after its base release (9.8 < 9.8p1); any other
//     letter run (rc, beta) against a number is "can't tell", never a match.
//   - Distribution backports (Ubuntu's 8.9p1-3ubuntu0.10 has fixes 8.9p1
//     upstream doesn't) are not this module's concern: it answers for the
//     upstream version it is given, and the caller says so.

/**
 * Raise this when cveMakerData.ts changes what is stored: a new name in
 * MAKER_PRODUCTS, or a form newly read. An index built under an older number is
 * treated as lacking the maker's data until the sync is run with --rebuild.
 */
export const MAKER_DATA_VERSION = 1;

/** The index must have synced this recently to be trusted (the job is nightly). */
export const CVE_INDEX_MAX_AGE_DAYS = 7;

const DAY_MS = 24 * 60 * 60 * 1000;
const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

// ---- CPE names ------------------------------------------------------------------

export type CpePart = "a" | "o" | "h";
export type CpeName = { part: CpePart; vendor: string; product: string; version: string | null };

function cpeField(raw: string | undefined): string | null {
  if (raw === undefined || raw === "" || raw === "*" || raw === "-") return null;
  return raw;
}

/** Lowercased, escapes removed: how cve_cpe_matches stores vendor and product. */
export function normaliseCpeComponent(raw: string): string {
  return raw.replace(/\\(.)/g, "$1").toLowerCase();
}

/** Splits a CPE 2.3 formatted string on unescaped colons (escapes kept). */
export function splitCpe23(cpe: string): string[] {
  const parts: string[] = [];
  let current = "";
  for (let i = 0; i < cpe.length; i++) {
    const ch = cpe[i];
    if (ch === "\\" && i + 1 < cpe.length) {
      current += ch + cpe[i + 1];
      i++;
    } else if (ch === ":") {
      parts.push(current);
      current = "";
    } else {
      current += ch;
    }
  }
  parts.push(current);
  return parts;
}

/**
 * Parses a CPE 2.2 URI (what nmap emits: "cpe:/a:openbsd:openssh:8.9p1") or a
 * CPE 2.3 formatted string (what NVD uses). The update field, when it names
 * one, is folded into the version ("4.4" + "p1" → "4.4p1"), matching how the
 * feed stores exact versions. Null when it isn't a CPE.
 */
export function parseCpe(cpe: string): CpeName | null {
  const s = cpe.trim();
  let fields: string[];
  if (s.startsWith("cpe:2.3:")) {
    fields = splitCpe23(s).slice(2);
  } else if (s.startsWith("cpe:/")) {
    try {
      fields = s.slice(5).split(":").map((f) => decodeURIComponent(f));
    } catch {
      return null;
    }
  } else {
    return null;
  }
  const [part, vendor, product, version, update] = fields;
  if (part !== "a" && part !== "o" && part !== "h") return null;
  if (!cpeField(vendor) || !cpeField(product)) return null;
  const v = cpeField(version);
  const u = cpeField(update);
  return {
    part,
    vendor: normaliseCpeComponent(vendor),
    product: normaliseCpeComponent(product),
    version: v ? normaliseCpeComponent(v) + (u ? normaliseCpeComponent(u) : "") : null,
  };
}

/**
 * vendor:product names nmap's service database uses that NVD files under a
 * different name. Each was checked against a real NVD record: NVD moved nginx
 * to F5 (CVE-2021-23017 reads f5:nginx), MySQL 8 CVEs read oracle:mysql
 * (CVE-2024-20963), and vsftpd is vsftpd_project:vsftpd (CVE-2011-2523).
 * The original name is still queried too — older CVEs stay under it.
 */
export const CPE_ALIASES: Record<string, string[]> = {
  "igor_sysoev:nginx": ["f5:nginx"],
  "nginx:nginx": ["f5:nginx"],
  "mysql:mysql": ["oracle:mysql"],
  "vsftpd:vsftpd": ["vsftpd_project:vsftpd"],
};

// ---- Versions ------------------------------------------------------------------

type Token = number | string;

function versionTokens(raw: string): Token[] | null {
  const s = raw.trim().toLowerCase();
  if (!/^\d/.test(s) || !/^[0-9a-z._+~-]+$/.test(s)) return null;
  const out: Token[] = [];
  for (const m of s.matchAll(/\d+|[a-z]+/g)) {
    if (/^\d/.test(m[0])) {
      const n = Number(m[0]);
      if (!Number.isSafeInteger(n)) return null;
      out.push(n);
    } else {
      out.push(m[0]);
    }
  }
  return out;
}

/** True when `raw` is a version this module can order at all. */
export function isOrderableVersion(raw: string): boolean {
  return versionTokens(raw) !== null;
}

export type VersionComparison = "lt" | "eq" | "gt" | "unknown";

/**
 * Compares a detected version with a bound. Beyond the shared prefix: trailing
 * zeros are equal (2.4 = 2.4.0); a portable suffix is later (9.8p1 > 9.8);
 * extra numbers on the detected side are later (2.4.49 > 2.4); extra numbers
 * on the bound side mean a partial detected version ("2.4" against 2.4.49),
 * which can't be placed; any other letters are "unknown".
 */
export function compareVersions(detected: string, bound: string): VersionComparison {
  const a = versionTokens(detected);
  const b = versionTokens(bound);
  if (!a || !b) return "unknown";
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    const x = a[i];
    const y = b[i];
    if (typeof x === "number" && typeof y === "number") {
      if (x !== y) return x < y ? "lt" : "gt";
    } else if (typeof x === "string" && typeof y === "string") {
      // Single letters order (OpenSSL's 1.0.2k < 1.0.2u); words don't.
      if (x === y) continue;
      return x.length === 1 && y.length === 1 ? (x < y ? "lt" : "gt") : "unknown";
    } else {
      return "unknown";
    }
  }
  const rest = (a.length > b.length ? a : b).slice(n);
  // Zeros first, so 2.4.0-rc1 against 2.4 is judged by its "rc", not its 0.
  while (rest[0] === 0) rest.shift();
  if (rest.length === 0) return "eq";
  const detectedLonger = a.length > b.length;
  if (rest[0] === "p" && (rest.length === 1 || typeof rest[1] === "number")) return detectedLonger ? "gt" : "lt";
  if (typeof rest[0] === "number") return detectedLonger ? "gt" : "unknown";
  return "unknown";
}

/** "8.9p1" → "8.9": for a criterion that names a version with any update. */
function withoutPortableSuffix(version: string): string {
  return version.replace(/p\d+$/i, "");
}

// ---- Index rows ---------------------------------------------------------------

/** One vulnerable, version-bounded criterion: NVD's, or the software maker's. */
export type CveMatchRow = {
  cve_id: string;
  /** Null when the maker's record doesn't say: it then matches any part. */
  part: CpePart | null;
  vendor: string;
  product: string;
  exact_version: string | null;
  /** The criterion names exact_version with update "*": 7.4 covers 7.4p1. */
  any_update: boolean;
  start_including: string | null;
  start_excluding: string | null;
  end_including: string | null;
  end_excluding: string | null;
  conditional: boolean;
  /** NVD's criterion, or the maker's product name, as written — the evidence a finding cites. */
  criteria: string;
  /** Who gave these versions, when it wasn't NVD: the CVE record's own source. */
  source?: string;
  /** The maker limits the flaw to these platforms, as written ("MacOS"). */
  platforms?: string[];
  /** A version this covers is "not known", not affected: the maker's data couldn't be read or says so. */
  uncertain?: true;
};

export type CveRecordRow = {
  cve_id: string;
  cvss_score: number | null;
  cvss_version: string | null;
  cvss_vector: string | null;
  summary: string | null;
  published_at: string | null;
  last_modified_at: string;
};

export type CveIndexState = {
  backfill_completed_at: string | null;
  last_success_at: string | null;
  last_modified_through: string | null;
  cve_count: number | null;
  /** The MAKER_DATA_VERSION every CVE was last read with; absent before the first rebuild. */
  maker_data_version?: number | null;
};

/** Whether a row carries a version bound at all; unbounded rows are never evidence. */
export function isVersionBounded(row: Pick<CveMatchRow, "exact_version" | "start_including" | "start_excluding" | "end_including" | "end_excluding">): boolean {
  return Boolean(row.exact_version || row.start_including || row.start_excluding || row.end_including || row.end_excluding);
}

export type RangeVerdict = "in" | "out" | "unknown";

export type Platform = "windows" | "macos" | "linux";

/**
 * Whether a maker's platform list covers the one the software runs on. Many
 * list processors there ("x64-based Systems"), which say nothing about the
 * platform: 64-bit Intel is what nearly every computer we check has, and a flaw
 * only in some other build is "unknown".
 */
function onPlatform(listed: string[], platform: Platform | undefined): RangeVerdict {
  const all = listed.map((p) => p.trim().toLowerCase());
  if (all.some((n) => n === "any" || n === "all" || n === "default")) return "in";
  const isProcessor = (n: string) => /^(x64|x86|x86_64|amd64|arm|arm64|32[- ]bit|64[- ]bit)(-based)?( systems?)?$/.test(n);
  const names = all.filter((n) => !isProcessor(n) && n !== "unknown" && n !== "n/a");
  if (names.length === 0) return all.some((n) => /64/.test(n) && !/arm/.test(n)) || !all.some(isProcessor) ? "in" : "unknown";
  const known = names.map((n) => (/^(microsoft )?windows$/.test(n) ? "windows" : /^(mac ?os( x)?|os x)$/.test(n) ? "macos" : n === "linux" ? "linux" : /^(ios|ipados|android)$/.test(n) ? "mobile" : null));
  if (["windows", "macos", "linux"].every((p) => known.includes(p as Platform))) return "in";
  if (!platform) return "unknown";
  return known.includes(platform) ? "in" : known.includes(null) ? "unknown" : "out";
}

/** Where `version` sits against one criterion. */
export function versionInCriterion(version: string, row: CveMatchRow, platform?: Platform): RangeVerdict {
  const verdict = versionInRange(version, row);
  if (verdict === "out") return "out";
  const here = row.platforms ? onPlatform(row.platforms, platform) : "in";
  if (here === "out") return "out";
  return row.uncertain || here === "unknown" ? "unknown" : verdict;
}

function versionInRange(version: string, row: CveMatchRow): RangeVerdict {
  // No bound covers every version: no evidence from NVD, "not known" from a maker.
  if (!isVersionBounded(row)) return row.uncertain ? "in" : "out";
  if (row.exact_version) {
    const cmp = compareVersions(row.any_update ? withoutPortableSuffix(version) : version, row.exact_version);
    return cmp === "eq" ? "in" : cmp === "unknown" ? "unknown" : "out";
  }
  let verdict: RangeVerdict = "in";
  const check = (bound: string | null, ok: (c: VersionComparison) => boolean) => {
    if (!bound || verdict === "out") return;
    const cmp = compareVersions(version, bound);
    if (cmp === "unknown") verdict = "unknown";
    else if (!ok(cmp)) verdict = "out";
  };
  check(row.start_including, (c) => c !== "lt");
  check(row.start_excluding, (c) => c === "gt");
  check(row.end_including, (c) => c !== "gt");
  check(row.end_excluding, (c) => c === "lt");
  return verdict;
}

/** Human form of a criterion's range, for finding evidence: ">= 8.6, <= 9.8". */
export function describeCriterion(row: CveMatchRow): string {
  if (row.exact_version) return row.any_update ? `${row.exact_version} (any update)` : row.exact_version;
  const parts: string[] = [];
  if (row.start_including) parts.push(`>= ${row.start_including}`);
  if (row.start_excluding) parts.push(`> ${row.start_excluding}`);
  if (row.end_including) parts.push(`<= ${row.end_including}`);
  if (row.end_excluding) parts.push(`< ${row.end_excluding}`);
  return parts.join(", ");
}

export type CveMatch = {
  cveId: string;
  cvssScore: number | null;
  cvssVersion: string | null;
  cvssVector: string | null;
  summary: string | null;
  publishedAt: string | null;
  /** NVD's CPE criterion that matched, or the maker's product name, as written. */
  matchedCriteria: string;
  /** Null when the versions are NVD's. Otherwise who gave them ("psirt@teamviewer.com"; "" when the record doesn't say). */
  reportedBy: string | null;
  /** The criterion's version range, human-readable. */
  range: string;
  /** NVD lists it as vulnerable only in combination with something else. */
  conditional: boolean;
};

/**
 * Pure: which CVEs `version` is inside the range of. A CVE matches when any
 * of its criteria is "in"; it is undetermined when none is "in" but one can't
 * be placed. An unconditional criterion wins over a conditional one.
 */
export function matchCriteria(version: string, rows: CveMatchRow[], platform?: Platform): { matched: Map<string, CveMatchRow>; undetermined: Set<string> } {
  const matched = new Map<string, CveMatchRow>();
  const undetermined = new Set<string>();
  for (const row of rows) {
    const verdict = versionInCriterion(version, row, platform);
    if (verdict === "in") {
      const seen = matched.get(row.cve_id);
      if (!seen || (seen.conditional && !row.conditional)) matched.set(row.cve_id, row);
    } else if (verdict === "unknown") {
      undetermined.add(row.cve_id);
    }
  }
  for (const id of matched.keys()) undetermined.delete(id);
  return { matched, undetermined };
}

// ---- Lookup ------------------------------------------------------------------------

export type CveQuery =
  /** A CPE (2.2 URI or 2.3); `version` overrides the CPE's own when given. */
  | { cpe: string; version?: string | null; platform?: Platform }
  | { vendor: string; product: string; version: string | null; part?: CpePart; platform?: Platform };

export type CveLookupResult =
  | {
      status: "checked";
      /** The CPE that was looked up, in 2.3 form with the compared version. */
      cpe: string;
      version: string;
      matches: CveMatch[];
      undetermined: string[];
      /** False when CVEs that NVD hasn't analysed may be missing: the index hasn't been rebuilt with the makers' data. */
      makerData: boolean;
      /** NVD's last-modified time the index is current to. */
      indexedThrough: string | null;
    }
  | { status: "version_unknown"; cpe: string }
  | { status: "unordered_version"; cpe: string; version: string }
  | { status: "error"; note: string };

/** Where the index lives. Each method throws on a failed read. */
export interface CveIndexStore {
  readState(): Promise<CveIndexState | null>;
  /** Every stored criterion for one vendor:product (all parts). */
  readMatches(vendor: string, product: string): Promise<CveMatchRow[]>;
  readRecords(cveIds: string[]): Promise<CveRecordRow[]>;
}

export type CveIndex = {
  lookup(query: CveQuery): Promise<CveLookupResult>;
  /** CVSS v3 scores by CVE id. A CVE the index has no v3 score for is absent. */
  scores(cveIds: string[]): Promise<{ status: "checked"; scores: Map<string, number> } | { status: "error"; note: string }>;
};

/** Null when the index is usable; otherwise why it isn't. */
export function indexUnusableReason(state: CveIndexState | null, now: Date, maxAgeDays: number = CVE_INDEX_MAX_AGE_DAYS): string | null {
  if (!state) return "CVE index has never been built (run the CVE index sync job).";
  if (!state.backfill_completed_at) return "CVE index's first full build has not finished.";
  const last = state.last_success_at ? Date.parse(state.last_success_at) : NaN;
  if (!Number.isFinite(last)) return "CVE index has no successful sync recorded.";
  const ageDays = (now.getTime() - last) / DAY_MS;
  if (ageDays > maxAgeDays) return `CVE index is stale: last synced ${Math.floor(ageDays)} days ago (limit ${maxAgeDays}).`;
  return null;
}

function toCpe23(name: Omit<CpeName, "version">, version: string | null): string {
  const esc = (s: string) => s.replace(/([^a-z0-9._-])/gi, "\\$1");
  return `cpe:2.3:${name.part}:${esc(name.vendor)}:${esc(name.product)}:${version ? esc(version) : "*"}:*:*:*:*:*:*:*`;
}

/**
 * The lookup API. One instance per scan (or per inventory upload): the index
 * state is read once, and each vendor:product's criteria once, then reused.
 */
export function createCveIndex(store: CveIndexStore, options: { now?: Date; maxAgeDays?: number } = {}): CveIndex {
  const now = options.now ?? new Date();
  let statePromise: Promise<{ state: CveIndexState | null; unusable: string | null }> | null = null;
  const rowsCache = new Map<string, Promise<CveMatchRow[]>>();
  const recordCache = new Map<string, CveRecordRow>();

  const loadState = () => {
    statePromise ??= store.readState().then((state) => ({ state, unusable: indexUnusableReason(state, now, options.maxAgeDays) }));
    return statePromise;
  };
  const loadRows = (vendor: string, product: string) => {
    const key = `${vendor}:${product}`;
    let p = rowsCache.get(key);
    if (!p) {
      p = store.readMatches(vendor, product);
      rowsCache.set(key, p);
    }
    return p;
  };

  return {
    async lookup(query) {
      let name: CpeName | null;
      if ("cpe" in query) {
        name = parseCpe(query.cpe);
        if (!name) return { status: "error", note: `Not a CPE name: ${query.cpe}` };
        if (query.version !== undefined) name = { ...name, version: query.version ? query.version.trim().toLowerCase() : null };
      } else {
        name = {
          part: query.part ?? "a",
          vendor: normaliseCpeComponent(query.vendor),
          product: normaliseCpeComponent(query.product),
          version: query.version ? query.version.trim().toLowerCase() : null,
        };
      }
      const cpe = toCpe23(name, name.version);
      if (!name.version) return { status: "version_unknown", cpe };
      if (!isOrderableVersion(name.version)) return { status: "unordered_version", cpe, version: name.version };

      try {
        const { state, unusable } = await loadState();
        if (unusable) return { status: "error", note: unusable };

        const keys = [`${name.vendor}:${name.product}`, ...(CPE_ALIASES[`${name.vendor}:${name.product}`] ?? [])];
        const rowSets = await Promise.all(
          keys.map((k) => {
            const [vendor, product] = k.split(":");
            return loadRows(vendor, product);
          })
        );
        const part = name.part;
        const rows = rowSets.flat().filter((r) => (r.part === null || r.part === part) && CVE_RE.test(r.cve_id));
        const { matched, undetermined } = matchCriteria(name.version, rows, query.platform);

        const missing = [...matched.keys()].filter((id) => !recordCache.has(id));
        if (missing.length > 0) for (const rec of await store.readRecords(missing)) recordCache.set(rec.cve_id, rec);

        const matches: CveMatch[] = [...matched.entries()].map(([cveId, row]) => {
          const rec = recordCache.get(cveId);
          return {
            cveId,
            cvssScore: rec?.cvss_score ?? null,
            cvssVersion: rec?.cvss_version ?? null,
            cvssVector: rec?.cvss_vector ?? null,
            summary: rec?.summary ?? null,
            publishedAt: rec?.published_at ?? null,
            matchedCriteria: row.criteria,
            reportedBy: row.source ?? null,
            range: describeCriterion(row),
            conditional: row.conditional,
          };
        });
        matches.sort((a, b) => (b.cvssScore ?? -1) - (a.cvssScore ?? -1) || a.cveId.localeCompare(b.cveId));
        return {
          status: "checked",
          cpe,
          version: name.version,
          matches,
          undetermined: [...undetermined].sort(),
          makerData: (state?.maker_data_version ?? 0) >= MAKER_DATA_VERSION,
          indexedThrough: state?.last_modified_through ?? null,
        };
      } catch (err) {
        return { status: "error", note: `CVE index read failed: ${(err as Error).message}` };
      }
    },

    async scores(cveIds) {
      try {
        const { unusable } = await loadState();
        if (unusable) return { status: "error", note: unusable };
        const wanted = [...new Set(cveIds)].filter((id) => CVE_RE.test(id));
        const missing = wanted.filter((id) => !recordCache.has(id));
        if (missing.length > 0) for (const rec of await store.readRecords(missing)) recordCache.set(rec.cve_id, rec);
        const scores = new Map<string, number>();
        for (const id of wanted) {
          const rec = recordCache.get(id);
          if (typeof rec?.cvss_score === "number" && rec.cvss_version?.startsWith("3")) scores.set(id, rec.cvss_score);
        }
        return { status: "checked", scores };
      } catch (err) {
        return { status: "error", note: `CVE index read failed: ${(err as Error).message}` };
      }
    },
  };
}

// ---- In-memory store ---------------------------------------------------------------------

/**
 * A store over rows already in memory: for tests, and for callers that load a
 * slice of the index themselves. Same contract as the Postgres store.
 */
export function memoryCveIndexStore(data: { state: CveIndexState | null; matches: CveMatchRow[]; records: CveRecordRow[] }): CveIndexStore {
  return {
    async readState() {
      return data.state;
    },
    async readMatches(vendor, product) {
      return data.matches.filter((r) => r.vendor === vendor && r.product === product);
    },
    async readRecords(cveIds) {
      const wanted = new Set(cveIds);
      return data.records.filter((r) => wanted.has(r.cve_id));
    },
  };
}
