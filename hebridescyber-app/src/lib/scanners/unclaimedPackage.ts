// Unclaimed private package names ("dependency confusion") — extends
// dependencyManifest.ts's package inventory with a third check, next to
// typosquatRisk.ts: does the repo depend on an npm or PyPI package whose name
// nobody holds on the public registry? If so, someone else could publish one
// under that name, and an install that isn't tied to the private registry may
// fetch theirs instead.
//
// READ-ONLY. It asks whether a name exists. It never publishes, reserves or
// registers one.
//
// PRIVACY. Asking about a private package tells the public registry its name,
// so a name is only sent when nothing already at hand answers the question:
//   - the lockfile says the public registry served it: it exists there;
//   - deps.dev already returned a licence for it: it exists there. (Every
//     package name already goes to OSV.dev and deps.dev for the vulnerability
//     and licence checks, private ones included; this check adds
//     registry.npmjs.org and pypi.org, for the leftover names only);
//   - it isn't a registry package (workspace, file:, link:, git, URL, bundled);
//   - its scope or source is tied to the private registry: not at risk.
// What is left is capped at MAX_NAME_LOOKUPS, and a rate limit stops the rest.
// Names never go into `notes` or a log line, only into findings and
// `incompleteChecks`, which are stored with the customer's own scan.
//
// EVIDENCE. Only the registry's own not-found reply counts. A failed,
// rate-limited, timed-out or unasked lookup is neither a finding nor clean: the
// name goes into `incompleteChecks`, which findingLifecycle.ts reads as "could
// not evaluate", so an open finding for it stays open.
//
// SEVERITY. Medium at most: the lockfile, a developer's own ~/.npmrc or a CI
// setting may already protect the install, and none of those is visible or
// certain from here. One step down when the repo sends installs to a private
// registry by default (which may still fall back to the public one), and one
// step down for a scoped npm name, where only the scope's owner can publish.
// A scoped name with no sign of another registry is info: it is most likely a
// private package on npmjs.com itself, which looks exactly like a missing one.

import type { Finding } from "./index";
import type { OsvEcosystem } from "./dependencyLockfiles";
import { isYamlMap, parseToml, parseYamlDocuments, type YamlValue } from "./lockfileSyntax";
import { normalisePyPiName } from "./osv";
import { unclaimedPackageRemediation } from "./remediationText";

export const UNCLAIMED_CHECK_ID = "dependency-manifest.unclaimed-package";

/** Root files that say which registry a package comes from. Read by dependencyManifest.ts alongside the lockfiles; their contents (which can hold tokens) are never stored. */
export const REGISTRY_CONFIG_FILES = [".npmrc", ".yarnrc.yml", "pnpm-workspace.yaml"];

/** Ceiling on names sent to the public registries per scan. */
export const MAX_NAME_LOOKUPS = 100;
export const MAX_UNCLAIMED_FINDINGS = 30;
const LOOKUP_CONCURRENCY = 5;
const LOOKUP_TIMEOUT_MS = 10_000;

export type UnclaimedEcosystem = "npm" | "PyPI";
const SLUG: Record<UnclaimedEcosystem, string> = { npm: "npm", PyPI: "pypi" };

/**
 * What the repo's own files say about where the package must come from.
 * "default": a private registry is the default, but nothing ties this package
 * to it. "none": nothing does. (Tied to it: never a candidate.)
 */
export type RegistryPinning = "none" | "default";

export type UnclaimedCandidate = {
  ecosystem: UnclaimedEcosystem;
  name: string;
  file: string;
  direct: boolean | null;
  /** Hosts, never full URLs: a registry URL can carry credentials. */
  privateHosts: string[];
  pinning: RegistryPinning;
};

export const unclaimedCheckId = (ecosystem: UnclaimedEcosystem, name: string) => `${UNCLAIMED_CHECK_ID}:${SLUG[ecosystem]}:${name}`;

// ---- Small readers ---------------------------------------------------------

const PUBLIC_HOSTS = new Set(["registry.npmjs.org", "registry.yarnpkg.com", "pypi.org", "pypi.python.org", "files.pythonhosted.org"]);

/** A registry setting: its host, or null when it can't be read (an unexpanded ${VARIABLE}). */
type Registry = { host: string | null };
const isPrivate = (r: Registry | undefined): boolean => !!r && (r.host === null || !PUBLIC_HOSTS.has(r.host));

function hostOf(url: string): string | null {
  if (/\$\{?\w/.test(url)) return null;
  try {
    return new URL(url).host.toLowerCase() || null;
  } catch {
    return null;
  }
}

const record = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const text = (v: unknown): string => (typeof v === "string" ? v : "");
const parseJson = (raw: string | undefined): Record<string, unknown> => {
  try {
    return record(JSON.parse((raw ?? "{}").replace(/^\uFEFF/, "")));
  } catch {
    return {};
  }
};
const parseTomlSafe = (raw: string | undefined): Record<string, unknown> => {
  try {
    return raw ? parseToml(raw) : {};
  } catch {
    return {};
  }
};

/** Where the repo's files say one package came from. */
type Origin =
  | { kind: "public" }
  | { kind: "private"; host: string }
  /** Not looked up by name at all: a URL or bundled copy. */
  | { kind: "direct" }
  | { kind: "unknown" };

function registryOrigin(host: string | null): Origin {
  if (host === null) return { kind: "unknown" };
  return PUBLIC_HOSTS.has(host) ? { kind: "public" } : { kind: "private", host };
}

/** A tarball URL: from a registry ("/<name>/-/<file>.tgz", GitHub Packages' "/download/@scope/…"), or a plain URL dependency. */
function tarballOrigin(url: string): Origin {
  if (!/^https?:/i.test(url)) return { kind: "direct" };
  return /\/-\/(?:@[^/]+\/)?[^/]+\.tgz|\/download\/@/i.test(url) ? registryOrigin(hostOf(url)) : { kind: "direct" };
}

type Origins = Map<string, Origin[]>;
const addOrigin = (origins: Origins, name: string, origin: Origin) => {
  origins.set(name, [...(origins.get(name) ?? []), origin]);
};

// ---- npm: origins and registry settings ------------------------------------

function npmLockOrigins(raw: string): Origins {
  const origins: Origins = new Map();
  const add = (name: string, e: Record<string, unknown>) => {
    if (e.link) return;
    if (e.inBundle || e.bundled) addOrigin(origins, name, { kind: "direct" });
    else addOrigin(origins, name, e.resolved ? tarballOrigin(text(e.resolved)) : { kind: "unknown" });
  };
  const lock = parseJson(raw);
  if (lock.packages) {
    for (const [path, value] of Object.entries(record(lock.packages))) {
      const at = path.lastIndexOf("node_modules/");
      if (at < 0) continue;
      const e = record(value);
      add(text(e.name) || path.slice(at + "node_modules/".length), e);
    }
    return origins;
  }
  const walk = (deps: unknown) => {
    for (const [name, value] of Object.entries(record(deps))) {
      const e = record(value);
      add(/^npm:((?:@[^/]+\/)?[^@]+)@/.exec(text(e.version))?.[1] ?? name, e);
      walk(e.dependencies);
    }
  };
  walk(lock.dependencies);
  return origins;
}

const descriptorName = (d: string): string => {
  const alias = /@npm:((?:@[^/]+\/)?[^@]+)@/.exec(d.slice(1))?.[1];
  return alias ?? d.slice(0, Math.max(d.indexOf("@", 1), 0));
};

function yarnClassicOrigins(raw: string): Origins {
  const origins: Origins = new Map();
  let name = "";
  for (const line of raw.split(/\r?\n/)) {
    if (/^[^\s#]/.test(line)) name = descriptorName(line.replace(/^"/, "").split(/"?,\s*|"?:$/)[0]);
    const url = /^ {2}resolved "?([^"\s]+)/.exec(line)?.[1];
    if (name && url) addOrigin(origins, name, tarballOrigin(url));
  }
  return origins;
}

function yarnBerryOrigins(raw: string): Origins {
  const origins: Origins = new Map();
  for (const doc of parseYamlDocuments(raw)) {
    for (const value of Object.values(isYamlMap(doc) ? doc : {})) {
      const resolution = isYamlMap(value) ? text(value.resolution) : "";
      const name = resolution.slice(0, Math.max(resolution.indexOf("@", 1), 0));
      if (!name) continue;
      // Berry records the archive URL only when it isn't the one the configured registry would imply.
      const archive = /__archiveUrl=([^&]+)/.exec(resolution)?.[1];
      let url = archive ?? "";
      try {
        url = decodeURIComponent(url);
      } catch {
        // Left encoded: read as an unknown origin below.
      }
      addOrigin(origins, name, archive ? tarballOrigin(url) : { kind: "unknown" });
    }
  }
  return origins;
}

function pnpmOrigins(raw: string): Origins {
  const origins: Origins = new Map();
  for (const doc of parseYamlDocuments(raw)) {
    const packages = isYamlMap(doc) && isYamlMap(doc.packages) ? doc.packages : {};
    for (const [key, value] of Object.entries(packages)) {
      const resolution: YamlValue | undefined = isYamlMap(value) ? value.resolution : undefined;
      const tarball = isYamlMap(resolution) ? text(resolution.tarball) : /tarball:\s*['"]?([^,}'"\s]+)/.exec(text(resolution))?.[1];
      if (!tarball) continue; // pnpm leaves it out for its configured registry: unknown
      const bare = key.replace(/\(.*$/, "").replace(/^[^/@]*\.[^/@]*(?=\/)/, "").replace(/^\//, "");
      const at = bare.lastIndexOf("@");
      addOrigin(origins, at > 0 ? bare.slice(0, at) : bare.slice(0, Math.max(bare.lastIndexOf("/"), 0)), tarballOrigin(tarball));
    }
  }
  return origins;
}

type NpmRegistries = { fallback?: Registry; scopes: Map<string, Registry> };

function readNpmrc(raw: string | undefined, into: NpmRegistries): void {
  for (const line of (raw ?? "").split(/\r?\n/)) {
    const m = /^\s*(?:(@[^:\s]+):)?registry\s*=\s*["']?([^"'\s]+)/.exec(line);
    if (!m) continue;
    const registry = { host: hostOf(m[2]) };
    if (m[1]) into.scopes.set(m[1].toLowerCase(), registry);
    else into.fallback = registry;
  }
}

function yamlRoot(raw: string | undefined): Record<string, YamlValue> {
  const doc = raw ? parseYamlDocuments(raw)[0] : null;
  return isYamlMap(doc) ? doc : {};
}

/** Each package manager reads its own files: Yarn berry ignores .npmrc, and only pnpm reads pnpm-workspace.yaml. */
function npmConfigFiles(file: string, contents: Record<string, string>): string[] {
  if (file === "yarn.lock") return /^__metadata:/m.test(contents[file] ?? "") ? [".yarnrc.yml"] : [".npmrc"];
  if (file === "pnpm-lock.yaml") return [".npmrc", "pnpm-workspace.yaml"];
  if (file === "package.json") return REGISTRY_CONFIG_FILES;
  return [".npmrc"];
}

function readNpmRegistries(contents: Record<string, string>, configFiles: string[]): NpmRegistries {
  const out: NpmRegistries = { scopes: new Map() };
  const set = (key: string, url: unknown) => {
    if (typeof url !== "string" || !url) return;
    if (key === "default") out.fallback = { host: hostOf(url) };
    else out.scopes.set(`@${key.replace(/^@/, "")}`.toLowerCase(), { host: hostOf(url) });
  };
  if (configFiles.includes(".npmrc")) readNpmrc(contents[".npmrc"], out);
  if (configFiles.includes(".yarnrc.yml")) {
    const yarn = yamlRoot(contents[".yarnrc.yml"]);
    set("default", yarn.npmRegistryServer);
    for (const [scope, def] of Object.entries(isYamlMap(yarn.npmScopes) ? yarn.npmScopes : {})) set(scope, isYamlMap(def) ? def.npmRegistryServer : null);
  }
  if (configFiles.includes("pnpm-workspace.yaml")) {
    const { registries } = yamlRoot(contents["pnpm-workspace.yaml"]);
    for (const [key, url] of Object.entries(isYamlMap(registries) ? registries : {})) set(key, url);
  }
  return out;
}

const NPM_NAME_RE = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/;
const scopeOf = (name: string): string | null => (name.startsWith("@") ? name.slice(0, name.indexOf("/")) : null);

/** package.json specifiers that name a registry package: not a path, link, workspace, git, URL or owner/repo shorthand. */
function manifestNpmName(name: string, spec: unknown): string | null {
  if (typeof spec !== "string") return null;
  const alias = /^npm:((?:@[^/]+\/)?[^@]+)(?:@|$)/.exec(spec);
  if (alias) return alias[1];
  if (/^catalog:/.test(spec)) return name;
  return /^[a-z][a-z0-9+.-]*:|^[\w.-]+\/[\w.-]+|^[.~/]/i.test(spec) ? null : name;
}

// ---- Python: origins and index settings -------------------------------------

type Pinned = RegistryPinning | "tied";
type PyPackage = { origins: Origin[]; pinning: Pinned };

function poetryPackages(contents: Record<string, string>): Map<string, PyPackage> {
  const out = new Map<string, PyPackage>();
  const poetry = record(record(parseTomlSafe(contents["pyproject.toml"]).tool).poetry);

  const tied = new Set<string>();
  const groups = [poetry.dependencies, poetry["dev-dependencies"], ...Object.values(record(poetry.group)).map((g) => record(g).dependencies)];
  for (const [name, spec] of groups.flatMap((g) => Object.entries(record(g)))) {
    const specs = Array.isArray(spec) ? spec : [spec];
    if (specs.length > 0 && specs.every((s) => text(record(s).source))) tied.add(normalisePyPiName(name));
  }
  const byHost = new Map<string, Pinned>();
  for (const s of Array.isArray(poetry.source) ? poetry.source.map(record) : []) {
    const host = hostOf(text(s.url));
    const priority = text(s.priority) || (s.secondary === true ? "secondary" : "primary");
    // "explicit" is only consulted by packages that name it. "supplemental" and "secondary" come after PyPI.
    if (host) byHost.set(host, priority === "explicit" ? "tied" : priority === "primary" || priority === "default" ? "default" : "none");
  }

  const lock = parseTomlSafe(contents["poetry.lock"]);
  for (const p of Array.isArray(lock.package) ? lock.package.map(record) : []) {
    const name = normalisePyPiName(text(p.name));
    const source = record(p.source);
    // Poetry records a source for everything that didn't come from PyPI.
    const origin: Origin = !source.type ? { kind: "public" } : source.type === "legacy" ? registryOrigin(hostOf(text(source.url))) : { kind: "direct" };
    const pinning = tied.has(name) ? "tied" : (origin.kind === "private" && byHost.get(origin.host)) || "none";
    out.set(name, { origins: [...(out.get(name)?.origins ?? []), origin], pinning });
  }
  return out;
}

function pipfilePackages(raw: string): Map<string, PyPackage> {
  const out = new Map<string, PyPackage>();
  const lock = parseJson(raw);
  const meta = record(lock._meta);
  const sources = (Array.isArray(meta.sources) ? meta.sources : []).map(record).map((s) => ({ name: text(s.name), origin: registryOrigin(hostOf(text(s.url))) }));
  for (const [rawName, value] of [...Object.entries(record(lock.default)), ...Object.entries(record(lock.develop))]) {
    // Pipenv installs a package only from the index it is bound to, else only from the first source.
    const index = text(record(value).index);
    const bound = index ? sources.find((s) => s.name === index) : undefined;
    const origin = (bound ?? sources[0])?.origin ?? { kind: "unknown" as const };
    out.set(normalisePyPiName(rawName), { origins: [origin], pinning: bound ? "tied" : origin.kind === "private" ? "default" : "none" });
  }
  return out;
}

function requirementsPackages(raw: string): Map<string, PyPackage> {
  const out = new Map<string, PyPackage>();
  const lines = raw.split(/\r?\n/).map((l) => l.replace(/(^|\s)#.*$/, "").trim());
  let main: Registry | undefined;
  let extra = false;
  let noIndex = false;
  for (const line of lines) {
    const option = /^(-i|--index-url|--extra-index-url|--no-index)(?:[\s=]+(\S+))?/.exec(line);
    if (!option) continue;
    if (option[1] === "--no-index") noIndex = true;
    else if (option[1] === "--extra-index-url") extra = true;
    else if (option[2]) main = { host: hostOf(option[2]) };
  }
  // pip gives every index equal weight and takes the highest version, so any extra index undoes a private main one.
  const pinning: Pinned = noIndex ? "tied" : isPrivate(main) && !extra ? "default" : "none";
  for (const line of lines) {
    const m = /^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.?)/.exec(line);
    // "name @ url", a path or a URL isn't looked up by name.
    if (!m || (m[2] && !/[=<>!~;\\(-]/.test(m[2])) || /\.(whl|zip|tar\.gz)$/i.test(line)) continue;
    out.set(normalisePyPiName(m[1]), { origins: [{ kind: "unknown" }], pinning });
  }
  return out;
}

// ---- Offline half: which names are worth asking about ------------------------

export type UnclaimedInput = {
  /** Repo-root file name → content, registry settings included. */
  contents: Record<string, string>;
  /** The files collectDependencyPackages() used. */
  files: Array<{ file: string; ecosystem: OsvEcosystem }>;
  packages: Array<{ ecosystem: OsvEcosystem; name: string; direct: boolean | null }>;
  /** "<ecosystem>:<name>" already known to exist publicly (deps.dev returned a licence). */
  publicNames: Set<string>;
  /** Files present in the repo that could not be read. */
  unreadable: string[];
};

export type CandidateResult = {
  candidates: UnclaimedCandidate[];
  /** checkIds (or prefixes) this scan could not decide, for the result's `incompleteChecks`. */
  incompleteChecks: string[];
  notes: string[];
};

/** Pure and offline: the packages whose public existence is both unknown and relevant. */
export function findUnclaimedCandidates(input: UnclaimedInput): CandidateResult {
  const out: CandidateResult = { candidates: [], incompleteChecks: [], notes: [] };
  for (const { file, ecosystem } of input.files) {
    if (ecosystem === "npm") npmCandidates(input, file, out);
    else if (ecosystem === "PyPI") pypiCandidates(input, file, out);
  }
  return out;
}

const cannotJudge = (out: CandidateResult, ecosystem: UnclaimedEcosystem, why: string) => {
  out.incompleteChecks.push(`${UNCLAIMED_CHECK_ID}:${SLUG[ecosystem]}`);
  out.notes.push(`Whether ${ecosystem} package names are unclaimed on the public registry was not checked: ${why}.`);
};

const hostsOf = (origins: Origin[]) => [...new Set(origins.flatMap((o) => (o.kind === "private" ? [o.host] : [])))].sort();
/** The files already answer it: served publicly, or never fetched by name. */
const settled = (origins: Origin[]) => origins.some((o) => o.kind === "public") || (origins.length > 0 && origins.every((o) => o.kind === "direct"));

function npmCandidates(input: UnclaimedInput, file: string, out: CandidateResult): void {
  const { contents } = input;
  const raw = contents[file] ?? "";
  let origins: Origins = new Map();
  let packages = input.packages.filter((p) => p.ecosystem === "npm");
  if (file === "package.json") {
    // Declared names, not `packages`: that list drops "*" and "latest", the ranges most open to this.
    const pkg = parseJson(raw);
    packages = [pkg.dependencies, pkg.optionalDependencies, pkg.devDependencies]
      .flatMap((deps) => Object.entries(record(deps)))
      .flatMap(([name, spec]) => manifestNpmName(name, spec) ?? [])
      .map((name) => ({ ecosystem: "npm" as const, name, direct: true }));
    if (packages.length > 0 && (pkg.workspaces || contents["pnpm-workspace.yaml"] !== undefined)) {
      return cannotJudge(out, "npm", "without a readable lockfile, the repository's own workspace packages can't be told from registry ones");
    }
  } else if (file === "yarn.lock") origins = /^__metadata:/m.test(raw) ? yarnBerryOrigins(raw) : yarnClassicOrigins(raw);
  else if (file === "pnpm-lock.yaml") origins = pnpmOrigins(raw);
  else origins = npmLockOrigins(raw);

  const undecided = [...new Map(packages.map((p) => [p.name, p])).values()]
    .filter((p) => p.name.length <= 214 && NPM_NAME_RE.test(p.name))
    .filter((p) => !input.publicNames.has(`npm:${p.name}`) && !settled(origins.get(p.name) ?? []))
    .sort((a, b) => a.name.localeCompare(b.name));
  if (undecided.length === 0) return;

  const configFiles = npmConfigFiles(file, contents);
  const unread = configFiles.filter((f) => input.unreadable.includes(f));
  if (unread.length > 0) return cannotJudge(out, "npm", `${unread.join(", ")} could not be read, so it isn't known which registry they are tied to`);
  const registries = readNpmRegistries(contents, configFiles);

  let unresolvedPins = 0;
  for (const { name } of undecided) {
    const privateHosts = hostsOf(origins.get(name) ?? []);
    const scope = scopeOf(name);
    const pin = scope ? registries.scopes.get(scope) : undefined;
    if (pin && pin.host === null) {
      unresolvedPins++;
      out.incompleteChecks.push(unclaimedCheckId("npm", name));
      continue;
    }
    const pinnedPrivately = isPrivate(pin);
    if (pinnedPrivately && privateHosts.every((h) => h === pin?.host)) continue;
    const direct = packages.some((p) => p.name === name && p.direct === true) ? true : packages.find((p) => p.name === name)!.direct;
    // A pin to the public registry overrides a private default for that scope.
    const pinning: RegistryPinning = pinnedPrivately || (!pin && isPrivate(registries.fallback)) ? "default" : "none";
    out.candidates.push({ ecosystem: "npm", name, file, direct, privateHosts, pinning });
  }
  if (unresolvedPins > 0) out.notes.push(`${unresolvedPins} scoped npm package(s) use a registry set through an environment variable, so whether their names are at risk could not be decided.`);
}

function pypiCandidates(input: UnclaimedInput, file: string, out: CandidateResult): void {
  const { contents } = input;
  const packages = file === "poetry.lock" ? poetryPackages(contents) : file === "Pipfile.lock" ? pipfilePackages(contents[file] ?? "") : requirementsPackages(contents[file] ?? "");
  // The lockfile parser's list leaves out git and path entries; requirements.txt has no such list.
  const listed = file === "requirements.txt" ? null : new Map(input.packages.filter((p) => p.ecosystem === "PyPI").map((p) => [p.name, p.direct]));
  const undecided = [...packages]
    .filter(([name, p]) => p.pinning !== "tied" && !settled(p.origins) && (!listed || listed.has(name)) && !input.publicNames.has(`PyPI:${name}`))
    .sort(([a], [b]) => a.localeCompare(b));
  if (undecided.length === 0) return;
  if (file === "poetry.lock" && input.unreadable.includes("pyproject.toml")) {
    return cannotJudge(out, "PyPI", "pyproject.toml could not be read, so it isn't known which source they are tied to");
  }
  for (const [name, p] of undecided) {
    out.candidates.push({ ecosystem: "PyPI", name, file, direct: listed ? listed.get(name) ?? null : true, privateHosts: hostsOf(p.origins), pinning: p.pinning as RegistryPinning });
  }
}

// ---- Online half: does the name exist? ---------------------------------------

export type PublicNameLookup = { status: "registered" } | { status: "not_registered" } | { status: "error"; rateLimited: boolean };

/**
 * One GET per name. PyPI is asked through the simple index, because its JSON
 * API also answers 404 for a registered project with no releases.
 */
export async function lookupPublicName(ecosystem: UnclaimedEcosystem, name: string): Promise<PublicNameLookup> {
  const url = ecosystem === "npm" ? `https://registry.npmjs.org/${encodeURIComponent(name)}` : `https://pypi.org/simple/${encodeURIComponent(name)}/`;
  const accept = ecosystem === "npm" ? "application/vnd.npm.install-v1+json" : "application/vnd.pypi.simple.v1+json";
  try {
    const res = await fetch(url, { headers: { Accept: accept }, signal: AbortSignal.timeout(LOOKUP_TIMEOUT_MS) });
    if (res.status === 404) {
      // npm's own not-found is JSON; a 404 page from a proxy in between isn't an answer.
      if (ecosystem === "npm" && typeof record(await res.json()).error !== "string") return { status: "error", rateLimited: false };
      return { status: "not_registered" };
    }
    await res.body?.cancel();
    return res.status === 200 ? { status: "registered" } : { status: "error", rateLimited: res.status === 429 };
  } catch {
    return { status: "error", rateLimited: false };
  }
}

export type UnclaimedAssessment = { findings: Finding[]; incompleteChecks: string[]; notes: string[] };

const SEVERITY_RANK: Record<Finding["severity"], number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** Asks the public registries about the candidates and builds the findings. Never throws. */
export async function assessUnclaimedCandidates(
  candidates: UnclaimedCandidate[],
  lookup: (ecosystem: UnclaimedEcosystem, name: string) => Promise<PublicNameLookup> = lookupPublicName
): Promise<UnclaimedAssessment> {
  // Strongest evidence first, so the cap drops the least likely names.
  const rank = (c: UnclaimedCandidate) => (c.privateHosts.length ? 0 : 2) + (c.direct === true ? 0 : 1);
  const ordered = [...candidates].sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));
  const asked = ordered.slice(0, MAX_NAME_LOOKUPS);
  const incompleteChecks = ordered.slice(MAX_NAME_LOOKUPS).map((c) => unclaimedCheckId(c.ecosystem, c.name));
  const notes: string[] = [];
  if (incompleteChecks.length > 0) notes.push(`Only ${MAX_NAME_LOOKUPS} of ${ordered.length} package names were checked for being unclaimed on the public registry.`);

  const unclaimed: UnclaimedCandidate[] = [];
  const rateLimited = new Set<UnclaimedEcosystem>();
  let failed = 0;
  let next = 0;
  const worker = async () => {
    while (next < asked.length) {
      const c = asked[next++];
      const result: PublicNameLookup = rateLimited.has(c.ecosystem) ? { status: "error", rateLimited: true } : await lookup(c.ecosystem, c.name);
      if (result.status === "not_registered") unclaimed.push(c);
      else if (result.status === "error") {
        if (result.rateLimited) rateLimited.add(c.ecosystem);
        failed++;
        incompleteChecks.push(unclaimedCheckId(c.ecosystem, c.name));
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(LOOKUP_CONCURRENCY, asked.length) }, worker));
  if (failed > 0) {
    notes.push(`${failed} of ${asked.length} public registry lookups for unclaimed package names did not complete${rateLimited.size ? " (rate limited)" : ""}; those packages have no verdict this scan.`);
  }

  const all = unclaimed
    .map((c) => ({ c, finding: buildUnclaimedPackageFinding(c) }))
    .sort((a, b) => SEVERITY_RANK[a.finding.severity] - SEVERITY_RANK[b.finding.severity] || a.c.name.localeCompare(b.c.name) || a.c.ecosystem.localeCompare(b.c.ecosystem));
  const findings = all.slice(0, MAX_UNCLAIMED_FINDINGS).map((x) => x.finding);
  const unlisted = all.slice(MAX_UNCLAIMED_FINDINGS);
  if (unlisted.length > 0) {
    // Not listed isn't fixed: keep any earlier finding for these open.
    incompleteChecks.push(...unlisted.map(({ c }) => unclaimedCheckId(c.ecosystem, c.name)));
    findings.push({
      checkId: "dependency-manifest.additional-unclaimed",
      severity: "info",
      title: `${unlisted.length} further unclaimed package name${unlisted.length === 1 ? "" : "s"} not listed individually`,
      detail: `${all.length} packages this project depends on have names nobody holds on the public registry; the first ${MAX_UNCLAIMED_FINDINGS} are listed. Additional: ${unlisted.slice(0, 10).map(({ c }) => c.name).join(", ")}${unlisted.length > 10 ? ` (+${unlisted.length - 10} more)` : ""}.`,
    });
  }
  return { findings, incompleteChecks, notes };
}

// ---- Finding -----------------------------------------------------------------

export function buildUnclaimedPackageFinding(c: UnclaimedCandidate): Finding {
  const scope = c.ecosystem === "npm" ? scopeOf(c.name) : null;
  const registry = c.ecosystem === "npm" ? "npm registry (registry.npmjs.org)" : "Python Package Index (pypi.org)";
  const steps: Array<Finding["severity"]> = ["medium", "low", "info"];
  const severity = steps[Math.min(2, (c.pinning === "default" ? 1 : 0) + (scope ? (c.privateHosts.length ? 1 : 2) : 0))];

  const from = c.privateHosts.length ? `, installed from ${c.privateHosts.join(" and ")}` : "";
  const pinned =
    c.pinning === "default"
      ? "The repository points installs at a private registry, but nothing ties this package to the registry it came from, and many private registries fall back to the public one for names they are asked for."
      : `Nothing in the files we read ties this package to a private ${c.ecosystem === "npm" ? "registry" : "index"}.`;
  const who = scope
    ? `On npm only whoever owns the ${scope} scope can publish under it, so the risk depends on who that is: if your organisation owns ${scope} on npmjs.com, nobody else can use this name; if nobody does, someone else could take the scope. We can't see who owns a scope, and npm gives the same "not found" answer for a private package, so this may be one you already control.`
    : "Someone else could publish a package under this name, and an install that asks the public registry could then fetch their code instead of yours.";

  return {
    checkId: unclaimedCheckId(c.ecosystem, c.name),
    severity,
    title: `Private package name not registered publicly: ${c.name}`,
    detail: `${c.file} lists "${c.name}"${from}, and the public ${registry} has no package with that name. ${who} ${pinned} A lockfile with integrity hashes protects installs that use it exactly, but not updates or fresh installs. Settings outside the repository (a developer's own configuration, or CI) aren't visible to this check.`,
    remediation: unclaimedPackageRemediation(c.ecosystem, c.name, scope),
    metadata: { ecosystem: c.ecosystem, packageName: c.name, file: c.file, direct: c.direct, registryPinning: c.pinning, privateHosts: c.privateHosts },
  };
}
