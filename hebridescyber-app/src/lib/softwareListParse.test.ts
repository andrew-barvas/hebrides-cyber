import { describe, expect, it } from "vitest";
import { MAX_LIST_PARTS, parseSoftwareList, readPurl } from "./softwareListParse";
import { buildPurl } from "./sbomExport";

const parse = (doc: unknown) => parseSoftwareList(JSON.stringify(doc));
const cdx = (components: unknown[]) => ({ bomFormat: "CycloneDX", specVersion: "1.5", components });
const none = { unidentified: 0, noVersion: 0, unsupported: 0, overLimit: 0 };

describe("readPurl", () => {
  it.each([
    ["pkg:npm/%40babel/core@7.1.0", "npm", "@babel/core", "7.1.0"],
    ["pkg:npm/@babel/core@7.1.0", "npm", "@babel/core", "7.1.0"],
    ["pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar", "Maven", "org.apache.logging.log4j:log4j-core", "2.14.1"],
    ["pkg:golang/github.com/gin-gonic/gin@v1.9.0#sub", "Go", "github.com/gin-gonic/gin", "1.9.0"],
    ["pkg:pypi/Ruamel.YAML_lib@1.0", "PyPI", "ruamel-yaml-lib", "1.0"],
    ["pkg:composer/Symfony/Console@5.0.0", "Packagist", "symfony/console", "5.0.0"],
    ["pkg:cargo/time@0.1.0%2Bbuild", "crates.io", "time", "0.1.0+build"],
  ])("reads %s", (purl, e, n, v) => {
    expect(readPurl(purl)).toEqual({ kind: "part", part: { e, n, v } });
  });

  it("reads back what our own export writes", () => {
    for (const [e, n, v] of [["npm", "@scope/name", "1.0.0"], ["Maven", "org.example:lib", "2.0"], ["Go", "github.com/a/b", "1.2.3"], ["PyPI", "requests", "2.0"]] as const) {
      expect(readPurl(buildPurl(e, n, v))).toEqual({ kind: "part", part: { e, n, v } });
    }
  });

  it("uses the file's own version when the URL has none", () => {
    expect(readPurl("pkg:npm/left-pad", "1.0.0")).toEqual({ kind: "part", part: { e: "npm", n: "left-pad", v: "1.0.0" } });
    expect(readPurl("pkg:npm/left-pad")).toEqual({ kind: "noVersion" });
  });

  it("never guesses at what it can't read", () => {
    expect(readPurl("left-pad@1.0.0")).toEqual({ kind: "unidentified" });
    expect(readPurl("pkg:npm/%E0%A4%A@1")).toEqual({ kind: "unidentified" });
    expect(readPurl("pkg:maven/nogroup@1")).toEqual({ kind: "unidentified" });
    expect(readPurl(`pkg:npm/${"a".repeat(400)}@1`)).toEqual({ kind: "unidentified" });
    expect(readPurl("pkg:deb/debian/openssl@3.0.1")).toEqual({ kind: "unsupported" });
    expect(readPurl("pkg:constructor/x@1")).toEqual({ kind: "unsupported" });
  });
});

describe("parseSoftwareList", () => {
  it("reads nested CycloneDX parts once each, and counts what it can't check", () => {
    const got = parse(cdx([
      { type: "library", name: "a", purl: "pkg:npm/a@1.0.0", components: [{ purl: "pkg:npm/b@2.0.0" }, { purl: "pkg:npm/a@1.0.0" }] },
      { type: "library", name: "mystery", version: "3" },
      { purl: "pkg:npm/c" },
      { purl: "pkg:apk/alpine/musl@1.2" },
      { type: "file", name: "a.js" },
      null,
    ]));
    expect(got).toEqual({ ok: true, list: { format: "cyclonedx", parts: [{ e: "npm", n: "a", v: "1.0.0" }, { e: "npm", n: "b", v: "2.0.0" }], total: 5, skipped: { ...none, unidentified: 1, noVersion: 1, unsupported: 1 } } });
  });

  it("reads SPDX 2 packages, leaving out the product the list describes", () => {
    const ref = (l: string) => [{ referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: l }];
    const got = parse({
      spdxVersion: "SPDX-2.3",
      relationships: [{ spdxElementId: "SPDXRef-DOCUMENT", relationshipType: "DESCRIBES", relatedSpdxElement: "SPDXRef-app" }],
      packages: [
        { SPDXID: "SPDXRef-app", name: "our-app", versionInfo: "1" },
        { SPDXID: "SPDXRef-1", name: "requests", versionInfo: "2.19.0", externalRefs: ref("pkg:pypi/requests") },
        { SPDXID: "SPDXRef-2", name: "x", versionInfo: "NOASSERTION", externalRefs: ref("pkg:npm/x") },
      ],
    });
    expect(got).toEqual({ ok: true, list: { format: "spdx", parts: [{ e: "PyPI", n: "requests", v: "2.19.0" }], total: 2, skipped: { ...none, noVersion: 1 } } });
  });

  it("holds a bounded number of parts and says how many are past it", () => {
    const got = parse(cdx(Array.from({ length: MAX_LIST_PARTS + 5 }, (_, i) => ({ purl: `pkg:npm/p${i}@1` }))));
    expect(got.ok && [got.list.parts.length, got.list.skipped.overLimit]).toEqual([MAX_LIST_PARTS, 5]);
  });

  it("survives a very deeply nested list", () => {
    // Written out by hand: JSON.stringify can run out of stack building it.
    const got = parseSoftwareList(`{"bomFormat":"CycloneDX","components":[${'{"components":['.repeat(2000)}{"purl":"pkg:npm/deep@1"}${"]}".repeat(2000)}]}`);
    expect(got.ok && got.list.parts).toEqual([{ e: "npm", n: "deep", v: "1" }]);
  });

  it("refuses too many entries, and anything that isn't a parts list, saying why", () => {
    const why = (r: ReturnType<typeof parseSoftwareList>) => (r.ok ? "" : r.error);
    expect(why(parse(cdx(Array.from({ length: 50_001 }, () => ({})))))).toMatch(/too many/);
    expect(why(parseSoftwareList("<bom/>"))).toMatch(/isn't a JSON file/);
    expect(why(parse([1]))).toMatch(/isn't a software parts list/);
    expect(why(parse({ hello: 1 }))).toMatch(/CycloneDX or SPDX 2/);
    expect(why(parse({ "@context": "x", "@graph": [] }))).toMatch(/SPDX 3/);
    expect(why(parse(cdx([])))).toMatch(/no parts/);
    expect(why(parse(cdx([{ name: "x" }])))).toMatch(/nothing to check/);
  });
});

describe("a package URL made to be slow", () => {
  it("is read at once however many slashes it has", () => {
    const slashes = "/".repeat(300_000);
    expect(readPurl(`pkg:npm/${slashes}left-pad@1.0.0`)).toEqual({ kind: "part", part: { e: "npm", n: "left-pad", v: "1.0.0" } });
    expect(readPurl(`pkg:npm/left-pad@1.0.0${slashes}`)).toEqual({ kind: "part", part: { e: "npm", n: "left-pad", v: "1.0.0" } });
    expect(readPurl(`pkg:npm/${slashes}`)).toEqual({ kind: "unidentified" });
  });
});
