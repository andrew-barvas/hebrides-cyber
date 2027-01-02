// CVE and end-of-life matching for a device inventory.
//
// Three sources, each used where it has real evidence:
// - OSV.dev for Linux distribution packages. Debian, Ubuntu, AlmaLinux and
//   Rocky Linux publish their advisories there per release, keyed on the
//   package name and the distro's own version ordering, which OSV compares
//   for us. Debian and Ubuntu key on the *source* package, which the agent
//   sends (dpkg's ${source:Package}).
// - The CPE -> CVE index (cveIndex.ts, P1-3) for desktop applications on
//   Windows and macOS, through CPE_PRODUCTS: a short, curated list of
//   programs whose installed version string is the version NVD uses. A
//   program not on the list is not matched (counted in `coverage`), never
//   mapped by guesswork. Where NVD gives a flaw no versions the index holds the
//   software maker's (source "maker"). A program with a flaw that can't be
//   placed against its version isn't counted as checked, and is named in
//   `unsure`.
//   It also scores the CVEs in AlmaLinux and Rocky Linux notices, which
//   often carry only the vendor's one-word rating.
// - endoflife.date (endOfLife.ts) for the operating system.
//
// EVIDENCE RULES (CLAUDE.md rule 7): a source that fails makes the match
// "partial" and adds a note; it never reads as "no CVEs".
import type { CveIndex } from "@/lib/cveIndex";
import { verdictFor, evaluateVersion, type EolEntry, type EolVerdict } from "@/lib/scanners/endOfLife";
import { cveIdsOf, osvCvss, osvSeverity, type OsvBatchQuery, type OsvBatchResult, type OsvVulnDetail } from "@/lib/scanners/osv";
import type { DeviceInventory, InventoryOs } from "./inventorySchema";

export type DeviceCve = {
  /** A CVE id where the advisory has one, else the advisory id. */
  id: string;
  /** Every CVE an AlmaLinux or Rocky Linux notice fixes, often dozens. Any
   *  other entry is one CVE, named by `id`, or a notice beside its CVEs. */
  cveIds?: string[];
  advisoryId: string;
  /** "maker": the versions are the software maker's, because NVD gives none. */
  source: "osv" | "nvd" | "maker";
  software: string;
  version: string;
  cvssScore: number | null;
  severity: string | null;
  /** true: a fixed version exists; false: none named yet; null: can't tell. */
  fixAvailable: boolean | null;
  fixedVersion: string | null;
  publishedAt: string | null;
  /** When the distribution released the fix; null when nothing dates it. */
  fixReleasedAt: string | null;
  summary: string | null;
};

export type OsEol = {
  product: string;
  cycle: string;
  state: EolVerdict["state"];
  eolDate: string | null;
};

export type DeviceMatch = {
  status: "checked" | "partial";
  matchedAt: string;
  cves: DeviceCve[];
  osEol: OsEol | null;
  /** Why the match is partial. */
  notes: string[];
  coverage: { softwareTotal: number; softwareChecked: number };
  /** Programs with a known flaw we couldn't say they have or don't. Absent on older matches. */
  unsure?: Array<{ software: string; version: string }>;
};

export type MatchDeps = {
  /** Null when the CVE index store couldn't be opened. */
  cveIndex: CveIndex | null;
  queryOsvBatch: (queries: OsvBatchQuery[]) => Promise<OsvBatchResult>;
  fetchOsvVulnDetails: (ids: string[]) => Promise<{ details: Map<string, OsvVulnDetail>; failed: string[] }>;
  fetchEolProduct: (product: string) => Promise<EolEntry[] | null>;
  now: Date;
};

/** Advisory details fetched per device at most; beyond it the match is partial.
 *  An up-to-date Ubuntu 24.04 server matched 3,335 in December 2026, nearly all
 *  with no fix released, so a low cap means Ubuntu can never pass. */
export const MAX_OSV_DETAILS = 10_000;
/** More failures than this is an outage, not a dropped request: don't retry. */
const MAX_OSV_RETRIES = 100;

// ---- Targets ---------------------------------------------------------------------

/** The OSV.dev ecosystem for a Linux release, or null when OSV has none we use. */
export function osvEcosystemFor(os: InventoryOs): string | null {
  if (os.family !== "linux") return null;
  const id = os.distro_id.toLowerCase();
  const v = os.distro_version_id;
  const major = /^(\d+)/.exec(v)?.[1];
  if (id === "debian" && major) return `Debian:${major}`;
  if (id === "ubuntu" && /^\d{2}\.\d{2}$/.test(v)) {
    // Even-year .04 releases are LTS; OSV names them "Ubuntu:22.04:LTS".
    const lts = Number(v.slice(0, 2)) % 2 === 0 && v.endsWith(".04");
    return `Ubuntu:${v}${lts ? ":LTS" : ""}`;
  }
  if (id === "almalinux" && major) return `AlmaLinux:${major}`;
  if (id === "rocky" && major) return `Rocky Linux:${major}`;
  return null;
}

/**
 * AlmaLinux and Rocky Linux keep the last few kernels installed. The one that
 * runs is the one that's vulnerable or not, so where a package is installed in
 * several versions and one is the running kernel's, the others don't count. A
 * newer kernel waiting for a restart is one of those others.
 */
function idleKernels(inv: DeviceInventory): Set<DeviceInventory["software"][number]> {
  const isRunning = (s: DeviceInventory["software"][number]) => s.source === "rpm" && inv.os.kernel === `${s.version}.${s.arch}`;
  const running = new Set(inv.software.filter(isRunning).map((s) => s.name));
  return new Set(inv.software.filter((s) => s.source === "rpm" && running.has(s.name) && !isRunning(s)));
}

/** OSV queries for a Linux inventory, one per (source) package. */
export function osvQueriesFor(inv: DeviceInventory, ecosystem: string): Array<OsvBatchQuery & { label: string }> {
  const byName = new Map<string, OsvBatchQuery & { label: string }>();
  const idle = idleKernels(inv);
  for (const s of inv.software) {
    if ((s.source !== "dpkg" && s.source !== "rpm") || idle.has(s)) continue;
    // Debian/Ubuntu advisories name source packages; Alma/Rocky name binaries.
    const useSource = s.source === "dpkg" && s.source_name;
    const name = useSource ? s.source_name : s.name;
    const version = useSource ? s.source_version || s.version : s.version;
    if (!name || !version) continue;
    const key = `${name}@${version}`;
    if (!byName.has(key)) byName.set(key, { ecosystem, name, version, label: name });
  }
  return [...byName.values()];
}

type CpeProduct = { name: RegExp; vendor: string; product: string; sources?: Array<"registry" | "app" | "pkgutil"> };

// Programs whose reported version is NVD's version for the CPE. Checked by
// hand against NVD's CPE dictionary; add only with the same check. First
// match wins, so specific names come before general ones.
export const CPE_PRODUCTS: CpeProduct[] = [
  { name: /^Google Chrome$/i, vendor: "google", product: "chrome" },
  { name: /^Mozilla Firefox ESR\b/i, vendor: "mozilla", product: "firefox_esr" },
  { name: /^Mozilla Firefox\b|^Firefox$/i, vendor: "mozilla", product: "firefox" },
  { name: /^Mozilla Thunderbird\b|^Thunderbird$/i, vendor: "mozilla", product: "thunderbird" },
  { name: /^Microsoft Edge$/i, vendor: "microsoft", product: "edge_chromium" },
  { name: /^Microsoft Visual Studio Code\b|^Visual Studio Code$/i, vendor: "microsoft", product: "visual_studio_code" },
  { name: /^7-Zip\b/i, vendor: "7-zip", product: "7-zip" },
  { name: /^VLC media player$|^VLC$/i, vendor: "videolan", product: "vlc_media_player" },
  { name: /^PuTTY\b/i, vendor: "putty", product: "putty" },
  { name: /^WinSCP\b/i, vendor: "winscp", product: "winscp" },
  { name: /^FileZilla\b/i, vendor: "filezilla-project", product: "filezilla_client" },
  { name: /^Wireshark\b/i, vendor: "wireshark", product: "wireshark" },
  { name: /^LibreOffice\b/i, vendor: "libreoffice", product: "libreoffice" },
  { name: /^KeePass Password Safe\b|^KeePass$/i, vendor: "keepass", product: "keepass" },
  { name: /^TeamViewer\b/i, vendor: "teamviewer", product: "teamviewer" },
  { name: /^AnyDesk$/i, vendor: "anydesk", product: "anydesk" },
  { name: /^Git$|^Git version /i, vendor: "git-scm", product: "git", sources: ["registry"] },
  { name: /^Node\.js$/i, vendor: "nodejs", product: "node.js", sources: ["registry"] },
  { name: /^Slack$/i, vendor: "slack", product: "slack" },
  { name: /^Safari$/i, vendor: "apple", product: "safari", sources: ["app"] },
];

export function cpeProductFor(name: string, source: string): { vendor: string; product: string } | null {
  for (const p of CPE_PRODUCTS) {
    if (p.sources && !p.sources.includes(source as "registry")) continue;
    if (p.name.test(name.trim())) return { vendor: p.vendor, product: p.product };
  }
  return null;
}

// ---- OS end of life --------------------------------------------------------------

const LINUX_EOL_PRODUCTS: Record<string, string> = {
  ubuntu: "ubuntu",
  debian: "debian",
  rhel: "rhel",
  rocky: "rocky-linux",
  almalinux: "almalinux",
  fedora: "fedora",
  centos: "centos",
  linuxmint: "linuxmint",
  "opensuse-leap": "opensuse",
  sles: "sles",
};

/** The endoflife.date product for this OS, or null. */
export function osEolProduct(os: InventoryOs): string | null {
  if (os.family === "macos") return "macos";
  if (os.family === "windows") return /server/i.test(os.name) ? "windows-server" : "windows";
  return LINUX_EOL_PRODUCTS[os.distro_id.toLowerCase()] ?? null;
}

/**
 * The endoflife.date cycle an OS is on. Windows clients are
 * "<major>-<release>-<w|e>" (Home/Pro vs Enterprise/Education servicing);
 * servers are the year ("2022", "2012-r2"). Null when it can't be placed.
 */
export function placeOsCycle(os: InventoryOs, entries: EolEntry[], now: Date): EolVerdict | null {
  if (os.family === "windows") {
    const has = (cycle: string) => entries.find((e) => String(e.cycle).toLowerCase() === cycle);
    const server = /Server (\d{4})( R2)?/i.exec(os.name);
    if (server) {
      const hit = has(`${server[1]}${server[2] ? "-r2" : ""}`);
      return hit ? verdictFor(hit, now) : null;
    }
    if (/LTSC|LTSB/i.test(os.name)) return null; // long-term channel: its own cycles
    const build = Number(os.build);
    const major = /Windows 11/i.test(os.name) ? "11" : /Windows 10/i.test(os.name) ? "10" : build >= 22000 ? "11" : build > 0 ? "10" : null;
    const release = os.release.trim().toLowerCase();
    if (!major || !/^\d{2}h\d$/.test(release)) return null;
    const edition = /Enterprise|Education|IoT/i.test(os.name) ? "e" : "w";
    const hit = has(`${major}-${release}-${edition}`) ?? has(`${major}-${release}`);
    return hit ? verdictFor(hit, now) : null;
  }
  const version = os.family === "linux" ? os.distro_version_id || os.version : os.version;
  return version ? evaluateVersion(entries, version, now) : null;
}

// ---- NVD helpers -----------------------------------------------------------------

/** "< 1.2.3" in a criterion's range means 1.2.3 is the first fixed version. */
export function fixedVersionFromRange(range: string): string | null {
  const m = /(?:^|,\s*)<\s+([^,\s]+)/.exec(range);
  return m ? m[1] : null;
}

function severityFromScore(score: number | null): string | null {
  if (score === null) return null;
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return score > 0 ? "low" : null;
}

// ---- OSV helpers -----------------------------------------------------------------

const SEVERITIES = ["low", "medium", "high", "critical"];
const higherOf = (a: string | null, b: string | null) => (SEVERITIES.indexOf(a ?? "") >= SEVERITIES.indexOf(b ?? "") ? a : b);

/** AlmaLinux and Rocky Linux open a notice's title with Red Hat's rating:
 *  "Important: glibc security update". AlmaLinux gives it nowhere else. */
function titleRating(detail: OsvVulnDetail): string | null {
  if (!/^(ALSA|RLSA)-/.test(detail.id)) return null;
  const word = /^(Critical|Important|Moderate|Low):/.exec(detail.summary ?? "")?.[1];
  return word ? { Critical: "critical", Important: "high", Moderate: "medium", Low: "low" }[word] ?? null : null;
}

/** The advisory's rating: the higher of osv.ts's reading and the notice's
 *  title, since the 14-day rule counts either; else Ubuntu's own priority. */
export function osvRating(detail: OsvVulnDetail): string | null {
  const rated = higherOf(osvSeverity(detail), titleRating(detail));
  if (rated) return rated;
  for (const s of detail.severity ?? []) {
    const score = String(s.score ?? "").toLowerCase();
    if (s.type === "Ubuntu" && ["critical", "high", "medium", "low"].includes(score)) return score;
  }
  return null;
}

/** Whether the advisory names a fixed version for this package in this ecosystem. */
export function osvFixFor(detail: OsvVulnDetail, ecosystem: string, name: string): { fixAvailable: boolean | null; fixedVersion: string | null } {
  const affected = (detail.affected ?? []).filter(
    (a) => a.package?.name === name && typeof a.package?.ecosystem === "string" && a.package.ecosystem.split(":").slice(0, 2).join(":") === ecosystem.split(":").slice(0, 2).join(":")
  );
  if (affected.length === 0) return { fixAvailable: null, fixedVersion: null };
  const fixes = affected.flatMap((a) => (a.ranges ?? []).flatMap((r) => (r.events ?? []).map((e) => e.fixed))).filter((f): f is string => typeof f === "string" && f.length > 0);
  return fixes.length > 0 ? { fixAvailable: true, fixedVersion: fixes[fixes.length - 1] } : { fixAvailable: false, fixedVersion: null };
}

/** A distribution's notice that it released a fix (USN-, DSA-, ALSA-...), not a
 *  record of the CVE itself (UBUNTU-CVE-..., DEBIAN-CVE-...). */
const isReleaseNotice = (advisoryId: string) => !/(^|-)CVE-\d/.test(advisoryId);

/**
 * Debian and Ubuntu publish a record per CVE that says which releases it
 * affects, so those decide. Their notices each cover several releases:
 * USN-7604-1 names a sudo CVE that Ubuntu 22.04 never had.
 */
const hasCveRecords = (ecosystem: string) => /^(Debian|Ubuntu):/.test(ecosystem);

/** The CVE a distribution's own record of it is about: UBUNTU-CVE-2026-1234 is
 *  CVE-2026-1234. Read from the name, so it holds when the record can't be read. */
const cveOfRecord = (advisoryId: string) => /(?:^|-)(CVE-\d{4}-\d{4,})$/.exec(advisoryId)?.[1];

/**
 * When the distribution released the fix for `detail`: the earliest notice, of
 * those OSV returned for this package, that names it and fixes this release.
 * A CVE record's own date is when the CVE was published, often weeks earlier.
 */
function fixReleasedAt(detail: OsvVulnDetail, notices: OsvVulnDetail[], ecosystem: string, name: string): string | null {
  const releasing = isReleaseNotice(detail.id) ? [detail] : notices.filter((n) => n.upstream?.includes(detail.id));
  const dates = releasing.filter((n) => osvFixFor(n, ecosystem, name).fixAvailable).map((n) => n.published);
  return dates.filter((d): d is string => typeof d === "string").sort()[0] ?? null;
}

/**
 * Whether a notice is for another version line of software this device has.
 * AlmaLinux and Rocky Linux ship some software in parallel lines ("modules"),
 * each patched on its own, and name the line in the title: "Important:
 * nodejs:20 security update". OSV compares only versions, so it returns that
 * notice for a fully patched Node.js 18 too. When the line can't be told, the
 * notice counts.
 */
function isForAnotherLine(detail: OsvVulnDetail, inv: DeviceInventory): boolean {
  const [, module, line] = /^\w+: ([\w.+-]+):(\d+(?:\.\d+)*) /.exec(detail.summary ?? "") ?? [];
  if (!module) return false;
  const rpms = inv.software.filter((s) => s.source === "rpm");
  const named = rpms.filter((s) => s.name === module);
  const installed = named.length > 0 ? named : rpms.filter((s) => s.source_name === module);
  return installed.length > 0 && !installed.some((s) => `${s.version.replace(/^\d+:/, "").split("-")[0]}.`.startsWith(`${line}.`));
}

/**
 * Rates AlmaLinux and Rocky Linux notices by the CVEs they fix. A "Moderate"
 * notice can fix a CVE scoring 7 or more, which the 14-day rule counts whatever
 * the vendor's word for it. Notices already rated high need no lookup.
 */
async function scoreNotices(cves: DeviceCve[], cveIndex: CveIndex | null, notes: string[]): Promise<void> {
  const isHigh = (c: DeviceCve) => c.severity === "high" || c.severity === "critical";
  const unsure = cves.filter((c) => c.fixAvailable && c.cveIds && !isHigh(c));
  if (unsure.length > 0) {
    const res = (await cveIndex?.scores(unsure.flatMap((c) => c.cveIds ?? []))) ?? { status: "error" as const, note: "it couldn't be opened" };
    if (res.status === "error") {
      notes.push(`CVE index unavailable (${res.note}), so the scores behind ${unsure.length} lower-rated updates are unknown.`);
    } else {
      for (const c of unsure) {
        const scores = (c.cveIds ?? []).flatMap((id) => res.scores.get(id) ?? []);
        if (scores.length === 0) continue;
        c.cvssScore = Math.max(c.cvssScore ?? 0, ...scores);
        c.severity = higherOf(c.severity, severityFromScore(c.cvssScore));
      }
    }
  }
  const unrated = cves.filter((c) => c.fixAvailable && c.severity === null && c.cvssScore === null).length;
  if (unrated > 0) notes.push(`${unrated} available updates have no published rating, so whether the 14-day rule covers them is unknown.`);
}

// ---- Matching --------------------------------------------------------------------

async function matchOsv(inv: DeviceInventory, ecosystem: string, deps: MatchDeps, notes: string[]): Promise<{ cves: DeviceCve[]; checked: number }> {
  const queries = osvQueriesFor(inv, ecosystem);
  if (queries.length === 0) return { cves: [], checked: 0 };
  const batch = await deps.queryOsvBatch(queries.map(({ ecosystem: e, name, version }) => ({ ecosystem: e, name, version })));
  if (!batch.ok) {
    notes.push(`OSV.dev lookup failed (${batch.error}), so package vulnerabilities are unknown.`);
    return { cves: [], checked: 0 };
  }
  // Release notices first: they're few, and they date the fixes.
  const allIds = [...new Set(batch.vulnIds.flat())].sort((a, b) => Number(isReleaseNotice(b)) - Number(isReleaseNotice(a)));
  const wanted = allIds.slice(0, MAX_OSV_DETAILS);
  if (allIds.length > wanted.length) notes.push(`${allIds.length - wanted.length} advisories weren't read in this run (over ${MAX_OSV_DETAILS}).`);
  let { details, failed } = wanted.length > 0 ? await deps.fetchOsvVulnDetails(wanted) : { details: new Map<string, OsvVulnDetail>(), failed: [] };
  // Among thousands of requests one or two drop, and one gap is enough to stop
  // a device passing.
  if (failed.length > 0 && failed.length <= MAX_OSV_RETRIES) {
    const again = await deps.fetchOsvVulnDetails(failed);
    details = new Map([...details, ...again.details]);
    failed = again.failed;
  }
  if (failed.length > 0) notes.push(`${failed.length} OSV.dev advisories couldn't be read, so their severity is unknown.`);

  const cves: DeviceCve[] = [];
  const seen = new Set<string>();
  queries.forEach((q, i) => {
    const notices = batch.vulnIds[i].filter(isReleaseNotice).flatMap((id) => details.get(id) ?? []).filter((n) => !n.withdrawn);
    for (const advisoryId of batch.vulnIds[i]) {
      const detail = details.get(advisoryId);
      if (detail?.withdrawn) continue;
      if (detail && !hasCveRecords(ecosystem) && isForAnotherLine(detail, inv)) continue;
      const id = cveOfRecord(advisoryId) ?? (detail && cveIdsOf([detail])[0]) ?? advisoryId;
      // Distributions name a notice's CVEs in `upstream`, not `aliases`.
      const noticeCves = detail && !hasCveRecords(ecosystem) ? cveIdsOf([detail, ...(detail.upstream ?? []).map((u) => ({ id: u }))]) : [];
      const key = `${q.name}:${id}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const fix = detail ? osvFixFor(detail, ecosystem, q.name) : { fixAvailable: null, fixedVersion: null };
      const cvss = detail ? osvCvss(detail) : null;
      cves.push({
        id,
        ...(noticeCves.length > 0 ? { cveIds: noticeCves } : {}),
        advisoryId,
        source: "osv",
        software: q.name,
        version: q.version,
        cvssScore: cvss?.score ?? null,
        severity: detail ? osvRating(detail) : null,
        ...fix,
        publishedAt: detail?.published ?? null,
        fixReleasedAt: detail ? fixReleasedAt(detail, notices, ecosystem, q.name) : null,
        summary: detail?.summary ? detail.summary.slice(0, 300) : null,
      });
    }
  });
  if (!hasCveRecords(ecosystem)) await scoreNotices(cves, deps.cveIndex, notes);
  return { cves, checked: queries.length };
}

async function matchCpe(inv: DeviceInventory, deps: MatchDeps, notes: string[]): Promise<{ cves: DeviceCve[]; checked: number; unsure: NonNullable<DeviceMatch["unsure"]> }> {
  const targets = new Map<string, { vendor: string; product: string; version: string; label: string }>();
  for (const s of inv.software) {
    if (s.source !== "registry" && s.source !== "app" && s.source !== "pkgutil") continue;
    const cpe = cpeProductFor(s.name, s.source);
    if (!cpe || !s.version) continue;
    targets.set(`${cpe.vendor}:${cpe.product}@${s.version}`, { ...cpe, version: s.version, label: s.name });
  }
  const unsure: NonNullable<DeviceMatch["unsure"]> = [];
  if (targets.size === 0) return { cves: [], checked: 0, unsure };
  if (!deps.cveIndex) {
    notes.push("The CVE index couldn't be opened, so application vulnerabilities are unknown.");
    return { cves: [], checked: 0, unsure };
  }
  const cves: DeviceCve[] = [];
  let checked = 0;
  let indexError: string | null = null;
  for (const t of targets.values()) {
    const res = await deps.cveIndex.lookup({ vendor: t.vendor, product: t.product, version: t.version, platform: inv.os.family });
    if (res.status === "error") {
      indexError ??= res.note;
      continue;
    }
    if (res.status !== "checked") continue;
    if (res.undetermined.length > 0) unsure.push({ software: t.label, version: t.version });
    else if (res.makerData) checked++;
    for (const m of res.matches) {
      // Vulnerable only alongside another product (a particular OS, say):
      // the index can't tell whether that holds here.
      if (m.conditional) continue;
      const fixedVersion = fixedVersionFromRange(m.range);
      cves.push({
        id: m.cveId,
        advisoryId: m.cveId,
        source: m.reportedBy === null ? "nvd" : "maker",
        software: t.label,
        version: t.version,
        cvssScore: m.cvssScore,
        severity: severityFromScore(m.cvssScore),
        fixAvailable: fixedVersion ? true : null,
        fixedVersion,
        publishedAt: m.publishedAt,
        fixReleasedAt: null,
        summary: m.summary,
      });
    }
  }
  if (indexError) notes.push(`CVE index unavailable (${indexError}), so some application vulnerabilities are unknown.`);
  return { cves, checked, unsure };
}

async function matchOsEol(os: InventoryOs, deps: MatchDeps, notes: string[]): Promise<OsEol | null> {
  const product = osEolProduct(os);
  if (!product) return null;
  const entries = await deps.fetchEolProduct(product);
  if (!entries) {
    notes.push("endoflife.date couldn't be reached, so OS support status is unknown.");
    return null;
  }
  const verdict = placeOsCycle(os, entries, deps.now);
  if (!verdict) {
    notes.push("We couldn't tell which version of the operating system this is, so whether it is still supported is unknown.");
    return null;
  }
  return { product, cycle: verdict.cycle, state: verdict.state, eolDate: verdict.state === "supported" ? null : verdict.eolDate };
}

export async function matchInventory(inv: DeviceInventory, deps: MatchDeps): Promise<DeviceMatch> {
  const notes: string[] = [];
  const ecosystem = osvEcosystemFor(inv.os);
  const [osv, cpe, osEol] = await Promise.all([
    ecosystem ? matchOsv(inv, ecosystem, deps, notes) : Promise.resolve({ cves: [], checked: 0 }),
    matchCpe(inv, deps, notes),
    matchOsEol(inv.os, deps, notes),
  ]);
  const cves = [...osv.cves, ...cpe.cves].sort((a, b) => (b.cvssScore ?? -1) - (a.cvssScore ?? -1) || a.id.localeCompare(b.id));
  return {
    status: notes.length > 0 ? "partial" : "checked",
    matchedAt: deps.now.toISOString(),
    cves,
    osEol,
    notes,
    coverage: { softwareTotal: inv.software.length, softwareChecked: osv.checked + cpe.checked },
    unsure: cpe.unsure,
  };
}

/** A stored match read back from jsonb: trusted only as far as its shape. */
export function asDeviceMatch(raw: unknown): DeviceMatch | null {
  if (!raw || typeof raw !== "object") return null;
  const m = raw as Partial<DeviceMatch>;
  if ((m.status !== "checked" && m.status !== "partial") || !Array.isArray(m.cves) || !Array.isArray(m.notes)) return null;
  return m as DeviceMatch;
}

/**
 * The previous match, cut to the CVEs whose software and version are still
 * installed in `inv`. The inventory route evaluates a fresh report against
 * this until the matching job re-runs, so an upgrade clears its CVEs at once
 * instead of an hour later; a newly installed program waits for the job.
 */
export function carryMatchForward(match: DeviceMatch | null, inv: DeviceInventory): DeviceMatch | null {
  if (!match) return null;
  const installed = new Set<string>();
  for (const s of inv.software) {
    installed.add(`${s.name}@${s.version}`);
    if (s.source_name) installed.add(`${s.source_name}@${s.source_version || s.version}`);
  }
  const still = (c: { software: string; version: string }) => installed.has(`${c.software}@${c.version}`);
  return { ...match, cves: match.cves.filter(still), ...(match.unsure ? { unsure: match.unsure.filter(still) } : {}) };
}
