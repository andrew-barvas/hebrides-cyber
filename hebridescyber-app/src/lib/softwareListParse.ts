// Reads a software parts list (SBOM) in CycloneDX or SPDX JSON into the parts
// we can check. Pure and client-safe: the page runs it in the browser, so only
// names and versions are ever sent to us.
//
// The file is someone else's data. Nothing in it is followed or run, and its
// size, depth and number of parts are bounded. A part we can't check is
// counted with the reason, never dropped quietly.

/** OSV.dev's names for the package registries we can look up, by package-URL type. */
const ECOSYSTEM_FOR_PURL = { npm: "npm", pypi: "PyPI", composer: "Packagist", golang: "Go", maven: "Maven", gem: "RubyGems", cargo: "crates.io", nuget: "NuGet" } as const;
export const SOFTWARE_ECOSYSTEMS = ["npm", "PyPI", "Packagist", "Go", "Maven", "RubyGems", "crates.io", "NuGet"] as const;
export type SoftwareEcosystem = (typeof SOFTWARE_ECOSYSTEMS)[number];

export type SoftwarePart = { e: SoftwareEcosystem; n: string; v: string };
export type SoftwareListFormat = "cyclonedx" | "spdx";
/** Why a part wasn't checked. */
export type SkippedParts = {
  /** No package URL, so nothing says exactly what it is. */
  unidentified: number;
  /** Named, but with no version. */
  noVersion: number;
  /** From somewhere we can't look up, such as a Linux distribution. */
  unsupported: number;
  /** Past the most parts one list can hold. */
  overLimit: number;
};
export type ParsedSoftwareList = { format: SoftwareListFormat; parts: SoftwarePart[]; total: number; skipped: SkippedParts };
export type SoftwareListParse = { ok: true; list: ParsedSoftwareList } | { ok: false; error: string };

export const MAX_LIST_BYTES = 10 * 1024 * 1024;
export const MAX_LIST_PARTS = 2000;
export const MAX_PART_NAME = 300;
export const MAX_PART_VERSION = 100;
/** Entries looked at in one file, nested ones included. */
const MAX_ENTRIES = 50_000;

type Json = Record<string, unknown>;
const isObject = (v: unknown): v is Json => typeof v === "object" && v !== null && !Array.isArray(v);
const text = (v: unknown): string => (typeof v === "string" ? v.trim() : "");
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);

type Read = { kind: "part"; part: SoftwarePart } | { kind: "unidentified" | "noVersion" | "unsupported" };

/** A package URL (pkg:type/namespace/name@version) as a part we can look up. `fallbackVersion` is the file's own version field. */
export function readPurl(purl: string, fallbackVersion = ""): Read {
  const m = /^pkg:\/{0,2}([a-z0-9.+-]+)\/([^?#]+)/i.exec(purl.trim());
  if (!m) return { kind: "unidentified" };
  const type = m[1].toLowerCase();
  // Not a pattern: /\/+$/ takes minutes on a long run of slashes, and the file is someone else's.
  let end = m[2].length;
  while (end > 0 && m[2][end - 1] === "/") end--;
  const path = m[2].slice(0, end);
  // The version follows the last @ after the last slash; an npm scope's @ comes before one.
  const at = path.indexOf("@", path.lastIndexOf("/") + 1);
  let segments: string[];
  let version: string;
  try {
    segments = (at > 0 ? path.slice(0, at) : path).split("/").filter(Boolean).map(decodeURIComponent);
    version = (at > 0 ? decodeURIComponent(path.slice(at + 1)) : "").trim() || fallbackVersion.trim();
  } catch {
    return { kind: "unidentified" };
  }
  if (!Object.hasOwn(ECOSYSTEM_FOR_PURL, type)) return { kind: "unsupported" };
  const e = ECOSYSTEM_FOR_PURL[type as keyof typeof ECOSYSTEM_FOR_PURL];
  if (segments.length === 0) return { kind: "unidentified" };
  let n = segments.join("/");
  if (e === "Maven") {
    if (segments.length < 2) return { kind: "unidentified" };
    n = `${segments.slice(0, -1).join(".")}:${segments[segments.length - 1]}`;
  } else if (e === "PyPI") n = n.toLowerCase().replace(/[-_.]+/g, "-");
  else if (e === "Packagist") n = n.toLowerCase();
  if (e === "Go") version = version.replace(/^v(?=\d)/, "");
  if (!version) return { kind: "noVersion" };
  if (n.length > MAX_PART_NAME || version.length > MAX_PART_VERSION) return { kind: "unidentified" };
  return { kind: "part", part: { e, n, v: version } };
}

/** Every CycloneDX component, nested ones included, without recursion. */
function cycloneDxParts(doc: Json): Read[] | null {
  const out: Read[] = [];
  const queue: unknown[] = [...list(doc.components)];
  for (let i = 0; i < queue.length; i++) {
    if (i >= MAX_ENTRIES) return null;
    const c = queue[i];
    if (!isObject(c)) continue;
    for (const child of list(c.components)) queue.push(child);
    // A file inside a package isn't a part of its own.
    if (c.type === "file") continue;
    out.push(readPurl(text(c.purl), text(c.version)));
  }
  return out;
}

function spdxParts(doc: Json): Read[] | null {
  const packages = list(doc.packages);
  if (packages.length > MAX_ENTRIES) return null;
  // The product the list describes is not one of its parts.
  const described = new Set([...list(doc.documentDescribes), ...list(doc.relationships).filter(isObject).filter((r) => r.relationshipType === "DESCRIBES").map((r) => r.relatedSpdxElement)]);
  return packages
    .filter(isObject)
    .filter((p) => !described.has(p.SPDXID) || packages.length === 1)
    .map((p) => {
      const ref = list(p.externalRefs).filter(isObject).find((r) => r.referenceType === "purl");
      const version = text(p.versionInfo);
      return readPurl(text(ref?.referenceLocator), version === "NOASSERTION" ? "" : version);
    });
}

/** `raw` is the file's text, or the document itself when it arrived inside a JSON request. */
export function parseSoftwareList(raw: unknown): SoftwareListParse {
  let doc = raw;
  if (typeof raw === "string") {
    try {
      doc = JSON.parse(raw.replace(/^\uFEFF/, ""));
    } catch {
      return { ok: false, error: "That isn't a JSON file. Export the list as CycloneDX or SPDX in JSON." };
    }
  }
  if (!isObject(doc)) return { ok: false, error: "That file isn't a software parts list." };
  let format: SoftwareListFormat;
  let read: Read[] | null;
  if (doc.bomFormat === "CycloneDX") {
    format = "cyclonedx";
    read = cycloneDxParts(doc);
  } else if (typeof doc.spdxVersion === "string" && /^SPDX-2\./.test(doc.spdxVersion)) {
    format = "spdx";
    read = spdxParts(doc);
  } else if (Array.isArray(doc["@graph"])) {
    return { ok: false, error: "SPDX 3 files can't be read yet. Export the list as SPDX 2.3 or CycloneDX in JSON." };
  } else return { ok: false, error: "That file isn't a CycloneDX or SPDX 2 parts list." };
  if (read === null) return { ok: false, error: "That list has too many entries to read." };
  if (read.length === 0) return { ok: false, error: "There are no parts in that list." };

  const skipped: SkippedParts = { unidentified: 0, noVersion: 0, unsupported: 0, overLimit: 0 };
  const seen = new Map<string, SoftwarePart>();
  let repeats = 0;
  for (const r of read) {
    if (r.kind !== "part") {
      skipped[r.kind]++;
      continue;
    }
    const key = `${r.part.e}|${r.part.n}|${r.part.v}`;
    if (seen.has(key)) repeats++;
    else if (seen.size >= MAX_LIST_PARTS) skipped.overLimit++;
    else seen.set(key, r.part);
  }
  if (seen.size === 0) return { ok: false, error: "None of the parts in that list say exactly what they are (a package URL and a version), so there is nothing to check." };
  return { ok: true, list: { format, parts: [...seen.values()], total: read.length - repeats, skipped } };
}
