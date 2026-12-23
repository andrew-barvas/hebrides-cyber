import { afterEach, describe, expect, it, vi } from "vitest";
import {
  assessUnclaimedCandidates,
  buildUnclaimedPackageFinding,
  findUnclaimedCandidates,
  lookupPublicName,
  MAX_NAME_LOOKUPS,
  MAX_UNCLAIMED_FINDINGS,
  UNCLAIMED_CHECK_ID,
  unclaimedCheckId,
  type PublicNameLookup,
  type UnclaimedCandidate,
} from "./unclaimedPackage";
import { collectDependencyPackages } from "./dependencyManifest";
import { getComplianceRefs } from "./compliance";
import { scanCoverage, isCovered } from "../findingLifecycle";

afterEach(() => {
  vi.unstubAllGlobals();
});

/** Runs the offline half over repo files, exactly as the scan does. */
function candidatesFor(contents: Record<string, string>, opts: { publicNames?: string[]; unreadable?: string[] } = {}) {
  const collected = collectDependencyPackages(contents);
  return findUnclaimedCandidates({
    contents,
    files: collected.files,
    packages: collected.packages,
    publicNames: new Set(opts.publicNames ?? []),
    unreadable: opts.unreadable ?? [],
  });
}
const names = (r: { candidates: UnclaimedCandidate[] }) => r.candidates.map((c) => c.name);

const PRIVATE = "https://npm.acme.example";
const lock = (packages: Record<string, unknown>) => JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...packages } });
const privateEntry = (name: string) => ({ version: "1.0.0", resolved: `${PRIVATE}/${name}/-/${name.split("/").pop()}-1.0.0.tgz` });

const candidate = (over: Partial<UnclaimedCandidate> = {}): UnclaimedCandidate => ({
  ecosystem: "npm",
  name: "acme-billing",
  file: "package-lock.json",
  direct: true,
  privateHosts: ["npm.acme.example"],
  pinning: "none",
  ...over,
});

describe("findUnclaimedCandidates: npm lockfiles", () => {
  it("keeps a package served by a private registry with nothing pinning it", () => {
    const r = candidatesFor({ "package-lock.json": lock({ "node_modules/acme-billing": privateEntry("acme-billing") }) });
    expect(r.candidates).toEqual([
      expect.objectContaining({ ecosystem: "npm", name: "acme-billing", file: "package-lock.json", privateHosts: ["npm.acme.example"], pinning: "none" }),
    ]);
  });

  it("never needs a lookup for a package the public registry already served", () => {
    const r = candidatesFor({
      "package-lock.json": lock({
        "node_modules/lodash": { version: "4.17.21", resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz" },
        "node_modules/react": { version: "18.0.0", resolved: "https://registry.yarnpkg.com/react/-/react-18.0.0.tgz#abc" },
      }),
    });
    expect(r.candidates).toEqual([]);
  });

  it("never needs a lookup for a name deps.dev already knows", () => {
    const r = candidatesFor({ "package-lock.json": lock({ "node_modules/known": { version: "1.0.0" }, "node_modules/unknown": { version: "1.0.0" } }) }, { publicNames: ["npm:known"] });
    expect(names(r)).toEqual(["unknown"]);
  });

  it("skips workspace, file:, link:, git, URL-tarball and bundled packages", () => {
    const r = candidatesFor({
      "package-lock.json": lock({
        "packages/ui": { name: "acme-ui", version: "1.0.0" },
        "node_modules/acme-ui": { resolved: "packages/ui", link: true },
        "node_modules/from-file": { version: "1.0.0", resolved: "file:../from-file" },
        "node_modules/from-git": { version: "1.0.0", resolved: "git+ssh://git@github.com/acme/from-git.git#abc" },
        "node_modules/from-url": { version: "1.0.0", resolved: "https://codeload.github.com/acme/from-url/tar.gz/abc" },
        "node_modules/from-gitlab": { version: "1.0.0", resolved: "https://gitlab.com/acme/from-gitlab/-/archive/v1/from-gitlab-v1.tar.gz" },
        "node_modules/parent/node_modules/bundled": { version: "1.0.0", inBundle: true },
      }),
    });
    expect(r.candidates).toEqual([]);
  });

  it("skips a scope .npmrc pins to the private registry that served it", () => {
    const r = candidatesFor({
      ".npmrc": "; comment\n@acme:registry = https://npm.acme.example/\n//npm.acme.example/:_authToken=${TOKEN}\n",
      "package-lock.json": lock({ "node_modules/@acme/core": privateEntry("@acme/core"), "node_modules/@other/core": privateEntry("@other/core") }),
    });
    expect(names(r)).toEqual(["@other/core"]);
  });

  it("does not trust a pin that points somewhere other than where the package came from", () => {
    const r = candidatesFor({
      ".npmrc": "@acme:registry=https://elsewhere.example/",
      "package-lock.json": lock({ "node_modules/@acme/core": privateEntry("@acme/core") }),
    });
    expect(r.candidates).toEqual([expect.objectContaining({ name: "@acme/core", pinning: "default" })]);
  });

  it("a pin to the public registry is not a private pin", () => {
    const r = candidatesFor({
      ".npmrc": "@acme:registry=https://registry.npmjs.org/",
      "package-lock.json": lock({ "node_modules/@acme/core": privateEntry("@acme/core") }),
    });
    expect(r.candidates[0].pinning).toBe("none");
  });

  it("records a private default registry as weaker protection than a scope pin", () => {
    const r = candidatesFor({ ".npmrc": "registry=https://npm.acme.example/", "package-lock.json": lock({ "node_modules/acme-billing": privateEntry("acme-billing") }) });
    expect(r.candidates[0].pinning).toBe("default");
  });

  it("a scope pinned through an environment variable can't be judged, so it is left undecided and not looked up", () => {
    const r = candidatesFor({ ".npmrc": "@acme:registry=${ACME_REGISTRY}", "package-lock.json": lock({ "node_modules/@acme/core": privateEntry("@acme/core") }) });
    expect(r.candidates).toEqual([]);
    expect(r.incompleteChecks).toEqual([`${UNCLAIMED_CHECK_ID}:npm:@acme/core`]);
  });

  it("an unreadable .npmrc leaves every undecided npm name undecided, with no lookup", () => {
    const r = candidatesFor({ "package-lock.json": lock({ "node_modules/acme-billing": privateEntry("acme-billing") }) }, { unreadable: [".npmrc"] });
    expect(r.candidates).toEqual([]);
    expect(r.incompleteChecks).toEqual([`${UNCLAIMED_CHECK_ID}:npm`]);
    expect(r.notes.join(" ")).toContain(".npmrc");
  });

  it("ignores names npm would refuse to register", () => {
    const r = candidatesFor({ "package-lock.json": lock({ "node_modules/AcmeBilling": privateEntry("AcmeBilling") }) });
    expect(r.candidates).toEqual([]);
  });

  it("uses an alias's real name", () => {
    const r = candidatesFor({ "package-lock.json": lock({ "node_modules/billing": { ...privateEntry("acme-billing"), name: "acme-billing" } }) });
    expect(names(r)).toEqual(["acme-billing"]);
  });

  it("recognises GitHub Packages and GitLab registry tarballs", () => {
    const r = candidatesFor({
      "package-lock.json": lock({
        "node_modules/@acme/a": { version: "1.0.0", resolved: "https://npm.pkg.github.com/download/@acme/a/1.0.0/abc" },
        "node_modules/@acme/b": { version: "1.0.0", resolved: "https://gitlab.com/api/v4/projects/1/packages/npm/@acme/b/-/@acme/b-1.0.0.tgz" },
      }),
    });
    expect(r.candidates.map((c) => c.privateHosts)).toEqual([["npm.pkg.github.com"], ["gitlab.com"]]);
  });

  it("reads lockfile v1's nested tree", () => {
    const r = candidatesFor({ "package-lock.json": JSON.stringify({ lockfileVersion: 1, dependencies: { a: { version: "1.0.0", resolved: "https://registry.npmjs.org/a/-/a-1.0.0.tgz", dependencies: { "acme-deep": privateEntry("acme-deep") } } } }) });
    expect(names(r)).toEqual(["acme-deep"]);
  });

  it("reads yarn classic resolved URLs", () => {
    const r = candidatesFor({
      "yarn.lock": `# yarn lockfile v1\n\nacme-billing@^1.0.0:\n  version "1.0.0"\n  resolved "${PRIVATE}/acme-billing/-/acme-billing-1.0.0.tgz#aa"\n\nlodash@^4.0.0:\n  version "4.17.21"\n  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#bb"\n`,
    });
    expect(r.candidates).toEqual([expect.objectContaining({ name: "acme-billing", file: "yarn.lock", privateHosts: ["npm.acme.example"] })]);
  });

  it("reads yarn berry archive URLs and .yarnrc.yml scopes, ignoring .npmrc, which berry doesn't read", () => {
    const yarnLock = [
      "__metadata:",
      "  version: 8",
      "",
      `"@acme/core@npm:^1.0.0":`,
      "  version: 1.0.0",
      `  resolution: "@acme/core@npm:1.0.0::__archiveUrl=https%3A%2F%2Fnpm.acme.example%2F%40acme%2Fcore%2F-%2Fcore-1.0.0.tgz"`,
      "",
    ].join("\n");
    const npmrc = "@acme:registry=https://npm.acme.example/";
    expect(candidatesFor({ "yarn.lock": yarnLock, ".npmrc": npmrc }).candidates).toEqual([expect.objectContaining({ name: "@acme/core", privateHosts: ["npm.acme.example"], pinning: "none" })]);
    const yarnrc = `npmScopes:\n  acme:\n    npmRegistryServer: "https://npm.acme.example"\n`;
    expect(candidatesFor({ "yarn.lock": yarnLock, ".yarnrc.yml": yarnrc }).candidates).toEqual([]);
  });

  it("reads pnpm tarball URLs", () => {
    const r = candidatesFor({
      "pnpm-lock.yaml": [
        "lockfileVersion: '9.0'",
        "packages:",
        "  acme-billing@1.0.0:",
        `    resolution: {integrity: sha512-aa==, tarball: ${PRIVATE}/acme-billing/-/acme-billing-1.0.0.tgz}`,
        "  no-origin@1.0.0:",
        "    resolution: {integrity: sha512-bb==}",
      ].join("\n"),
    });
    expect(r.candidates.map((c) => [c.name, c.privateHosts])).toEqual([["acme-billing", ["npm.acme.example"]], ["no-origin", []]]);
  });
});

describe("findUnclaimedCandidates: package.json only", () => {
  it("includes ranges the vulnerability check can't use, and skips non-registry specifiers", () => {
    const r = candidatesFor({
      "package.json": JSON.stringify({
        dependencies: { "acme-any": "*", "acme-latest": "latest", w: "workspace:*", f: "file:../f", l: "link:../l", g: "git+https://github.com/a/g.git", gh: "acme/gh", h: "github:acme/h", u: "https://x.example/u.tgz", al: "npm:acme-real@^1.0.0" },
        devDependencies: { "acme-dev": "^1.0.0" },
      }),
    });
    expect(names(r)).toEqual(["acme-any", "acme-dev", "acme-latest", "acme-real"]);
  });

  it("cannot tell a workspace sibling from a registry package without a lockfile, so it decides nothing", () => {
    const r = candidatesFor({ "package.json": JSON.stringify({ workspaces: ["packages/*"], dependencies: { "@acme/ui": "*" } }) });
    expect(r.candidates).toEqual([]);
    expect(r.incompleteChecks).toEqual([`${UNCLAIMED_CHECK_ID}:npm`]);
  });
});

describe("findUnclaimedCandidates: Python", () => {
  it("requirements.txt: an extra index is no protection, a sole private index is weaker evidence", () => {
    const body = "acme_Billing[pdf]>=1.0 ; python_version > '3.8'  # c\nunpinned-lib\n-e ./local\n./wheels/x.whl\nremote @ https://x.example/r.whl\ngit+https://github.com/a/b.git\n-r more.txt\n";
    const extra = candidatesFor({ "requirements.txt": `--extra-index-url https://user:secret@pypi.acme.example/simple\n${body}` });
    expect(extra.candidates.map((c) => [c.name, c.pinning])).toEqual([["acme-billing", "none"], ["unpinned-lib", "none"]]);
    expect(JSON.stringify(extra)).not.toContain("secret");
    expect(candidatesFor({ "requirements.txt": `--index-url=https://pypi.acme.example/simple\n${body}` }).candidates[0].pinning).toBe("default");
    expect(candidatesFor({ "requirements.txt": `-i https://pypi.acme.example/simple\n--extra-index-url https://pypi.org/simple\n${body}` }).candidates[0].pinning).toBe("none");
    expect(candidatesFor({ "requirements.txt": `--no-index\n${body}` }).candidates).toEqual([]);
  });

  const poetryLock = `[[package]]\nname = "acme-billing"\nversion = "1.0.0"\n\n[package.source]\ntype = "legacy"\nurl = "https://pypi.acme.example/simple"\nreference = "acme"\n\n[[package]]\nname = "requests"\nversion = "2.31.0"\n\n[[package]]\nname = "from-git"\nversion = "1.0.0"\n\n[package.source]\ntype = "git"\nurl = "https://github.com/a/b.git"\n\n[metadata]\nlock-version = "2.0"\n`;
  const pyproject = (dep: string, priority: string) => `[tool.poetry.dependencies]\nacme-billing = ${dep}\n\n[[tool.poetry.source]]\nname = "acme"\nurl = "https://pypi.acme.example/simple"\npriority = "${priority}"\n`;

  it("poetry.lock: only packages from a private source, graded by how pyproject.toml binds them", () => {
    const run = (dep: string, priority: string) => candidatesFor({ "poetry.lock": poetryLock, "pyproject.toml": pyproject(dep, priority) }).candidates.map((c) => [c.name, c.pinning]);
    expect(run(`"^1.0"`, "supplemental")).toEqual([["acme-billing", "none"]]);
    expect(run(`"^1.0"`, "primary")).toEqual([["acme-billing", "default"]]);
    expect(run(`{ version = "^1.0", source = "acme" }`, "supplemental")).toEqual([]);
    expect(run(`"^1.0"`, "explicit")).toEqual([]);
  });

  it("an unreadable pyproject.toml leaves poetry's private packages undecided", () => {
    const r = candidatesFor({ "poetry.lock": poetryLock }, { unreadable: ["pyproject.toml"] });
    expect(r.candidates).toEqual([]);
    expect(r.incompleteChecks).toEqual([`${UNCLAIMED_CHECK_ID}:pypi`]);
  });

  it("Pipfile.lock: skips packages bound to an index, keeps unbound ones behind a private first source", () => {
    const pip = (first: string) =>
      JSON.stringify({
        _meta: { sources: [{ name: first, url: first === "acme" ? "https://pypi.acme.example/simple" : "https://pypi.org/simple" }, { name: "other", url: "https://pypi.acme.example/simple" }] },
        default: { bound: { version: "==1.0.0", index: "other" }, unbound: { version: "==1.0.0" } },
        develop: {},
      });
    expect(candidatesFor({ "Pipfile.lock": pip("acme") }).candidates.map((c) => [c.name, c.pinning])).toEqual([["unbound", "default"]]);
    expect(candidatesFor({ "Pipfile.lock": pip("pypi") }).candidates).toEqual([]);
  });
});

describe("lookupPublicName", () => {
  const stub = (fn: () => Promise<Response>) => {
    const mock = vi.fn<(url: string, init?: RequestInit) => Promise<Response>>(fn);
    vi.stubGlobal("fetch", mock);
    return mock;
  };

  // Replies below were recorded from the live registries for a made-up name (2026-12-23).
  it("npm: only its own JSON not-found counts as not registered", async () => {
    const mock = stub(async () => new Response('{"error":"Not found"}', { status: 404, headers: { "content-type": "application/json" } }));
    expect(await lookupPublicName("npm", "@acme/core")).toEqual({ status: "not_registered" });
    expect(mock.mock.calls[0][0]).toBe("https://registry.npmjs.org/%40acme%2Fcore");
    expect(mock.mock.calls[0][1]?.signal).toBeInstanceOf(AbortSignal);
  });

  it("npm: a 404 page from something in between is an error", async () => {
    stub(async () => new Response("<html>blocked</html>", { status: 404, headers: { "content-type": "text/html" } }));
    expect((await lookupPublicName("npm", "acme")).status).toBe("error");
  });

  it("PyPI: asks the simple index, which also knows projects with no releases", async () => {
    const mock = stub(async () => new Response("404 Not Found", { status: 404, headers: { "content-type": "text/plain; charset=UTF-8" } }));
    expect(await lookupPublicName("PyPI", "acme-billing")).toEqual({ status: "not_registered" });
    expect(mock.mock.calls[0][0]).toBe("https://pypi.org/simple/acme-billing/");
  });

  it("200 is registered", async () => {
    stub(async () => new Response("{}"));
    expect(await lookupPublicName("npm", "lodash")).toEqual({ status: "registered" });
    expect(await lookupPublicName("PyPI", "six")).toEqual({ status: "registered" });
  });

  it.each([401, 403, 451, 500, 503])("HTTP %i is an error, not an answer", async (status) => {
    stub(async () => new Response("{}", { status }));
    expect(await lookupPublicName("npm", "x")).toEqual({ status: "error", rateLimited: false });
  });

  it("429 is an error flagged as rate limiting", async () => {
    stub(async () => new Response("{}", { status: 429 }));
    expect(await lookupPublicName("PyPI", "x")).toEqual({ status: "error", rateLimited: true });
  });

  it("a timeout or network failure is an error", async () => {
    stub(async () => {
      throw new DOMException("timed out", "TimeoutError");
    });
    expect(await lookupPublicName("npm", "x")).toEqual({ status: "error", rateLimited: false });
  });
});

describe("assessUnclaimedCandidates", () => {
  it("reports only names the registry says don't exist", async () => {
    const lookup = vi.fn(async (_e: string, name: string): Promise<PublicNameLookup> => ({ status: name === "acme-billing" ? "not_registered" : "registered" }));
    const r = await assessUnclaimedCandidates([candidate(), candidate({ name: "taken" })], lookup);
    expect(r.findings.map((f) => f.checkId)).toEqual([`${UNCLAIMED_CHECK_ID}:npm:acme-billing`]);
    expect(r.incompleteChecks).toEqual([]);
    expect(r.notes).toEqual([]);
  });

  it("a failed lookup is neither a finding nor clean, and keeps the earlier finding open", async () => {
    const r = await assessUnclaimedCandidates([candidate(), candidate({ name: "ok" })], async (_e, name) => (name === "ok" ? { status: "registered" } : { status: "error", rateLimited: false }));
    expect(r.findings).toEqual([]);
    expect(r.incompleteChecks).toEqual([`${UNCLAIMED_CHECK_ID}:npm:acme-billing`]);
    expect(r.notes.join(" ")).toContain("1 of 2");
    expect(r.notes.join(" ")).not.toContain("acme-billing");

    const coverage = scanCoverage({ dependencyManifest: { status: "completed", incompleteChecks: r.incompleteChecks } });
    expect(isCovered("dependencymanifest", coverage, `${UNCLAIMED_CHECK_ID}:npm:acme-billing`)).toBe(false);
    expect(isCovered("dependencymanifest", coverage, `${UNCLAIMED_CHECK_ID}:npm:ok`)).toBe(true);
    expect(isCovered("dependencymanifest", coverage, "dependency-manifest.npm:lodash")).toBe(true);
  });

  it("stops asking once a registry rate-limits it, without stopping the other registry", async () => {
    const lookup = vi.fn(async (e: string): Promise<PublicNameLookup> => (e === "npm" ? { status: "error", rateLimited: true } : { status: "not_registered" }));
    const many = Array.from({ length: 40 }, (_, i) => candidate({ name: `acme-${i}` }));
    const r = await assessUnclaimedCandidates([...many, candidate({ ecosystem: "PyPI", name: "acme-py" })], lookup);
    expect(lookup.mock.calls.filter(([e]) => e === "npm").length).toBeLessThanOrEqual(5);
    expect(r.incompleteChecks).toHaveLength(40);
    expect(r.findings.map((f) => f.checkId)).toEqual([`${UNCLAIMED_CHECK_ID}:pypi:acme-py`]);
  });

  it("bounds lookups and leaves the rest undecided", async () => {
    const lookup = vi.fn(async (): Promise<PublicNameLookup> => ({ status: "registered" }));
    const r = await assessUnclaimedCandidates(Array.from({ length: MAX_NAME_LOOKUPS + 3 }, (_, i) => candidate({ name: `acme-${i}` })), lookup);
    expect(lookup).toHaveBeenCalledTimes(MAX_NAME_LOOKUPS);
    expect(r.incompleteChecks).toHaveLength(3);
    expect(r.notes.join(" ")).toContain(String(MAX_NAME_LOOKUPS));
  });

  it("rolls up a long list, and never lets an unlisted name look fixed", async () => {
    const r = await assessUnclaimedCandidates(Array.from({ length: MAX_UNCLAIMED_FINDINGS + 2 }, (_, i) => candidate({ name: `acme-${String(i).padStart(3, "0")}` })), async () => ({ status: "not_registered" }));
    expect(r.findings).toHaveLength(MAX_UNCLAIMED_FINDINGS + 1);
    expect(r.findings.at(-1)).toMatchObject({ checkId: "dependency-manifest.additional-unclaimed", severity: "info" });
    expect(r.incompleteChecks).toHaveLength(2);
  });
});

describe("buildUnclaimedPackageFinding", () => {
  const severity = (over: Partial<UnclaimedCandidate>) => buildUnclaimedPackageFinding(candidate(over)).severity;

  it("grades by evidence: no pinning above a private default, unscoped above scoped", () => {
    expect(severity({ pinning: "none" })).toBe("medium");
    expect(severity({ pinning: "default" })).toBe("low");
    expect(severity({ name: "@acme/core", pinning: "none" })).toBe("low");
    expect(severity({ name: "@acme/core", pinning: "default" })).toBe("info");
    // Nothing shows it came from another registry: most likely a private package on npmjs.com itself, which is safe.
    expect(severity({ name: "@acme/core", pinning: "none", privateHosts: [] })).toBe("info");
  });

  it("says who a scoped name depends on, and only for scoped names", () => {
    const scoped = buildUnclaimedPackageFinding(candidate({ name: "@acme/core" }));
    expect(scoped.detail).toContain("only whoever owns the @acme scope");
    expect(scoped.detail).toContain("private package");
    expect(scoped.remediation).toContain("@acme:registry=");
    expect(buildUnclaimedPackageFinding(candidate()).detail).not.toContain("scope");
  });

  it("attaches remediation and compliance, and never tells the reader to publish the name", () => {
    for (const c of [candidate(), candidate({ name: "@acme/core" }), candidate({ ecosystem: "PyPI", file: "requirements.txt" })]) {
      const f = buildUnclaimedPackageFinding(c);
      expect(f.remediation).toBeTruthy();
      expect(f.remediation).not.toMatch(/npm publish|twine|placeholder|reserve/i);
    }
    expect(getComplianceRefs(unclaimedCheckId("npm", "acme-billing")).map((r) => r.framework)).toContain("owasp-top-10");
  });

  it("PyPI remediation is about indexes, not npm scopes", () => {
    const f = buildUnclaimedPackageFinding(candidate({ ecosystem: "PyPI", name: "acme-billing", file: "requirements.txt", privateHosts: [] }));
    expect(f.checkId).toBe(`${UNCLAIMED_CHECK_ID}:pypi:acme-billing`);
    expect(f.remediation).toContain("--extra-index-url");
    expect(f.remediation).not.toContain(".npmrc");
  });
});
