import { describe, it, expect } from "vitest";
import { makerCriteria, type NvdAffected } from "./cveMakerData";
import { matchCriteria, type CveMatchRow } from "./cveIndex";

// Every record here is trimmed from NVD's CVE API 2.0 as served on 2027-01-02
// (the `affected` block), unless a test says it is made up.

type Data = NonNullable<NvdAffected["affectedData"]>[number];
const from = (source: string, ...affectedData: Data[]): NvdAffected[] => [{ source, affectedData }];
const rows = (affected: NvdAffected[], key: string): CveMatchRow[] =>
  makerCriteria(affected)
    .filter((r) => `${r.vendor}:${r.product}` === key)
    .map((r) => ({ cve_id: "CVE-2026-0001", ...r }));
/** What a lookup would say about one version: in the range, out of it, or not known. */
const verdict = (affected: NvdAffected[], key: string, version: string, platform?: "windows" | "macos" | "linux") => {
  const { matched, undetermined } = matchCriteria(version, rows(affected, key), platform);
  return matched.size > 0 ? "affected" : undetermined.size > 0 ? "not known" : "none found";
};

// CVE-2026-161271
const OPENSSH = from("cve@mitre.org", { vendor: "OpenBSD", product: "OpenSSH", defaultStatus: "unaffected", versions: [{ version: "0", lessThan: "10.7", versionType: "custom", status: "affected" }] });

describe("makerCriteria: plain ranges", () => {
  it("reads a maker's range under the name NVD's CPEs use, and keeps who gave it", () => {
    expect(makerCriteria(OPENSSH)).toEqual([
      {
        part: null,
        vendor: "openbsd",
        product: "openssh",
        exact_version: null,
        any_update: false,
        start_including: null,
        start_excluding: null,
        end_including: null,
        end_excluding: "10.7",
        conditional: false,
        criteria: "OpenBSD OpenSSH",
        source: "cve@mitre.org",
      },
    ]);
    expect(verdict(OPENSSH, "openbsd:openssh", "10.6p1")).toBe("affected");
    expect(verdict(OPENSSH, "openbsd:openssh", "10.7p1")).toBe("none found");
  });

  it("reads inclusive ends, single versions and several lines at once", () => {
    const wireshark = from(
      "cve@gitlab.com",
      { vendor: "Wireshark Foundation", product: "Wireshark", defaultStatus: "unaffected", versions: [{ version: "5.0.0", lessThan: "5.0.1", status: "affected" }, { version: "4.6.0", lessThanOrEqual: "4.6.10", status: "affected" }] },
    );
    expect(verdict(wireshark, "wireshark:wireshark", "4.6.10")).toBe("affected");
    expect(verdict(wireshark, "wireshark:wireshark", "4.6.11")).toBe("none found");
    const anydesk = from("disclosure@vulncheck.com", { vendor: "AnyDesk", product: "AnyDesk", defaultStatus: "unaffected", versions: [{ version: "7.0.15", status: "affected" }, { version: "v9.0.1", status: "affected" }] });
    expect(["7.0.15", "9.0.1", "9.0.2"].map((v) => verdict(anydesk, "anydesk:anydesk", v))).toEqual(["affected", "affected", "none found"]);
  });

  it("covers a portable release when the maker names only the base version", () => {
    const one = (version: string) => from("x", { vendor: "OpenBSD", product: "OpenSSH", versions: [{ version, status: "affected" }] });
    expect(verdict(one("8.9"), "openbsd:openssh", "8.9p1")).toBe("affected");
    expect(verdict(one("8.9p1"), "openbsd:openssh", "8.9p1")).toBe("affected");
    expect(verdict(one("8.9p1"), "openbsd:openssh", "8.9")).toBe("none found");
  });

  it("reads GitHub's comparator form, and a comparator repeated inside a bound", () => {
    // CVE-2026-59889
    const jackson = from("security-advisories@github.com", { vendor: "FasterXML", product: "jackson-databind", versions: [{ version: ">= 2.19.0, < 2.21.5", status: "affected" }, { version: "< 2.18.9", status: "affected" }, { version: "= 3.1.4", status: "affected" }] });
    expect(["2.18.8", "2.18.9", "2.19.0", "2.21.5", "3.1.4"].map((v) => verdict(jackson, "fasterxml:jackson-databind", v))).toEqual(["affected", "none found", "affected", "none found", "affected"]);
    // CVE-2026-101932, whose maker also says every other version is "unknown".
    const office = from("security@documentfoundation.org", { vendor: "The Document Foundation", product: "LibreOffice", defaultStatus: "unknown", versions: [{ version: "26.2", lessThan: "< 26.2.7", versionType: "26.2 series", status: "affected" }, { version: "26.8", lessThan: "< 26.8.2", versionType: "26.8 series", status: "affected" }] });
    expect(["26.2.6", "26.8.1", "26.4.0", "26.8.2"].map((v) => verdict(office, "libreoffice:libreoffice", v))).toEqual(["affected", "affected", "not known", "none found"]);
  });

  it("reads a wildcard end as the end of that release line", () => {
    const node = from("support@hackerone.com", { vendor: "NodeJS", product: "Node", defaultStatus: "unaffected", versions: [{ version: "4.0", lessThan: "4.*", status: "affected" }, { version: "20.1", lessThanOrEqual: "20.3.*", status: "affected" }] });
    expect(["4.9.1", "5.0.0", "20.3.9", "20.4.0"].map((v) => verdict(node, "nodejs:node.js", v))).toEqual(["affected", "none found", "affected", "none found"]);
  });
});

describe("makerCriteria: two versions joined by a hyphen", () => {
  const one = (version: string) => from("secalert_us@oracle.com", { vendor: "Oracle Corporation", product: "MySQL Server", versions: [{ version, status: "affected" }] });
  const says = (version: string, ...detected: string[]) => detected.map((v) => verdict(one(version), "oracle:mysql", v));
  it("reads Oracle's 'first-last' as a range", () => {
    // CVE-2026-114949
    expect(says("8.4.0-8.4.13", "8.3.9", "8.4.0", "8.4.9", "8.4.13", "8.4.14")).toEqual(["none found", "affected", "affected", "affected", "none found"]);
  });
  it("won't guess between a range and a build number", () => {
    expect(says("1.0-4.2", "2.0", "9.0")).toEqual(["not known", "not known"]);
    expect(says("8.4.13-8.4.0", "8.4.9")).toEqual(["not known"]);
  });
  it("still reads a build number or a suffix as one version", () => {
    expect(says("7.1.2-7019", "7.1.2-7019", "7.1.2-7020")).toEqual(["affected", "none found"]);
  });
});

describe("makerCriteria: release lines", () => {
  const many = (key: string, affected: NvdAffected[], versions: string[], platform?: "windows") => versions.map((v) => verdict(affected, key, v, platform));

  it("reads '7.2.x' as the whole line", () => {
    // CVE-2020-7059
    const php = from("security@php.net", { vendor: "PHP Group", product: "PHP", versions: [{ version: "7.2.x", lessThan: "7.2.27", status: "affected" }, { version: "5.6.x", status: "affected" }] });
    expect(many("php:php", php, ["7.2.0", "7.2.26", "7.2.27", "5.6.9", "5.7.0"])).toEqual(["affected", "affected", "none found", "affected", "none found"]);
  });

  it("says a line's own fix is fixed, when the maker calls unlisted versions 'unknown'", () => {
    // CVE-2026-101932
    const office = from("security@documentfoundation.org", { vendor: "The Document Foundation", product: "LibreOffice", defaultStatus: "unknown", versions: [{ version: "26.2.0", lessThan: "26.2.7", status: "affected" }, { version: "26.8.0", lessThan: "26.8.2", status: "affected" }] });
    expect(many("libreoffice:libreoffice", office, ["26.2.6", "26.2.7", "26.4.0", "25.8.1"])).toEqual(["affected", "none found", "not known", "not known"]);
  });

  it("reads F5's open range as the lines before the ones with a fix", () => {
    // CVE-2026-137663
    const nginx = from("f5sirt@f5.com", { vendor: "F5", product: "NGINX Open Source", defaultStatus: "unknown", versions: [{ version: "1.31.0", lessThan: "1.31.11", status: "affected" }, { version: "1.30.0", lessThan: "1.30.9", status: "affected" }, { version: "0.8.21", lessThan: "*", status: "affected" }] });
    expect(many("f5:nginx", nginx, ["1.24.0", "1.30.8", "1.30.9", "1.31.10", "1.31.11", "0.8.1"])).toEqual(["affected", "affected", "none found", "affected", "none found", "not known"]);
  });

  it("calls a fix inside anyone else's open range not known", () => {
    const acme = from("x", { vendor: "Acme", product: "Tool", versions: [{ version: "2.0.0", lessThan: "2.0.5", status: "affected" }, { version: "1.0", lessThan: "*", status: "affected" }] });
    expect(many("acme:tool", acme, ["1.5", "2.0.4", "2.0.5", "3.0"])).toEqual(["affected", "affected", "not known", "not known"]);
  });

  it("reads each macOS fix as its own release's, and the releases Apple doesn't list as not known", () => {
    // CVE-2026-114015, CVE-2026-112589. NVD gives macOS the same starts.
    const mac = (...fixes: string[]) => from("product-security@apple.com", { vendor: "Apple", product: "macOS", versions: fixes.map((lessThan) => ({ version: "0", lessThan, versionType: "custom", status: "affected" })) });
    expect(many("apple:macos", mac("14.8.10", "15.8.5", "26.7.5", "27.3.1"), ["14.8.9", "14.8.10", "15.8.4", "26.7.5", "27.3.1", "13.7"])).toEqual(["affected", "none found", "affected", "none found", "none found", "not known"]);
    expect(many("apple:macos", mac("27.3"), ["27.2", "27.3", "15.8.5", "28.0"])).toEqual(["affected", "none found", "not known", "none found"]);
  });

  it("reads Palo Alto's list of fixes as one per line, not as 'fixed from the first'", () => {
    // CVE-2026-0322
    const at = (...versions: string[]) => from("psirt@paloaltonetworks.com", { vendor: "Palo Alto Networks", product: "PAN-OS", defaultStatus: "unaffected", versions: [{ version: "12.1.0", lessThan: "12.1.10-h2", versionType: "custom", status: "affected", changes: versions.map((v) => ({ at: v, status: "unaffected" })) }] });
    for (const order of [["12.1.4-h12", "12.1.7-h8", "12.1.10-h2"], ["12.1.10-h2", "12.1.7-h8", "12.1.4-h12"]]) {
      expect(many("paloaltonetworks:pan-os", at(...order), ["12.1.3", "12.1.5", "12.1.7-h8", "12.1.10-h2"])).toEqual(["affected", "not known", "not known", "none found"]);
    }
  });

  it("follows Palo Alto's later fixes past the end of the range", () => {
    // CVE-2026-0284: the range ends at the first fix, but 12.1.7 wasn't fixed until 12.1.7-h2.
    const pan = from("psirt@paloaltonetworks.com", { vendor: "Palo Alto Networks", product: "PAN-OS", defaultStatus: "unaffected", versions: [{ version: "12.1.0", lessThan: "12.1.4-h8", versionType: "custom", status: "affected", changes: ["12.1.4-h8", "12.1.7-h2", "12.1.8"].map((at) => ({ at, status: "unaffected" })) }] });
    expect(many("paloaltonetworks:pan-os", pan, ["12.1.3", "12.1.5", "12.1.7-h1", "12.1.8"])).toEqual(["affected", "not known", "not known", "none found"]);
  });

  it("joins Citrix's release and build, and won't read a build it can't join", () => {
    // CVE-2023-4967
    const adc = from("secure@citrix.com", { vendor: "Cloud Software Group", product: "NetScaler Gateway", defaultStatus: "unaffected", versions: [{ version: "14.1", lessThan: "8.50", status: "affected" }, { version: "13.1", lessThan: "49.15", status: "affected" }] });
    expect(many("citrix:netscaler_gateway", adc, ["14.1-8.49", "14.1-8.50", "13.1-49.14", "13.1-49.15"])).toEqual(["affected", "none found", "affected", "none found"]);
    // CVE-2026-10816, from NetScaler's newer source.
    const newer = from("50a63c94-1ea7-4568-8c11-eb79e7c5a2b5", { vendor: "NetScaler", product: "Gateway", defaultStatus: "unaffected", versions: [{ version: "13.1", lessThan: "63.18", status: "affected" }] });
    expect(many("citrix:netscaler_gateway", newer, ["13.1-63.17", "13.1-63.18", "14.1-72.61"])).toEqual(["affected", "none found", "none found"]);
    const fips = from("secure@citrix.com", { vendor: "Cloud Software Group", product: "NetScaler Gateway", defaultStatus: "unaffected", versions: [{ version: "13.1-FIPS", lessThan: "37.164", status: "affected" }] });
    expect(many("citrix:netscaler_gateway", fips, ["14.1-8.50"])).toEqual(["not known"]);
  });

  it("doesn't call a newer version flawed when the maker lists only the fix itself", () => {
    // CVE-2025-0283
    const ics = from("3c1d8aa1-5a33-4ea4-8992-aadd6440af75", { vendor: "Ivanti", product: "Connect Secure", defaultStatus: "affected", versions: [{ version: "22.7R2.5", status: "unaffected" }] });
    expect(many("ivanti:connect_secure", ics, ["22.7R2.4", "22.7R2.5", "22.8R1"])).toEqual(["affected", "none found", "not known"]);
  });

  it("keeps a version with a note to its own line", () => {
    // CVE-2026-125687
    const tv = from("psirt@teamviewer.com", { vendor: "TeamViewer", product: "Full Client", defaultStatus: "unaffected", platforms: ["Windows"], versions: [{ version: "15.0", lessThan: "15.84", status: "affected" }, { version: "15.64.0  (Legacy Windows 7 & 8)", lessThan: "15.64.11 (Legacy Windows 7 & 8)", status: "affected" }] });
    expect(many("teamviewer:teamviewer", tv, ["15.50", "15.64.3", "15.64.12", "15.70", "15.84"], "windows")).toEqual(["affected", "not known", "not known", "affected", "none found"]);
  });
});

describe("makerCriteria: what can't be read is 'not known', never 'none found'", () => {
  const product = (versions: Data["versions"], over: Partial<Data> = {}) => from("maker@example.com", { vendor: "Acme", product: "Tool", versions, ...over });
  it.each([
    ["free text", [{ version: "7.4 and earlier", status: "affected" }]],
    ["no version", [{ version: "n/a", status: "affected" }]],
    ["unspecified", [{ version: "unspecified", status: "affected" }]],
    ["words after the bound", [{ version: "0", lessThan: "1.4.83, when using mod_cgi", status: "affected" }]],
    ["a range that ends where it starts", [{ version: "2.19.2340", lessThan: "2.19.2340", status: "affected" }]],
    ["a range that runs backwards", [{ version: "3.0", lessThan: "2.0", status: "affected" }]],
    ["a commit", [{ version: "2e3c1ebe60f121e8df4fb3f544f0e9591d9a01e4", status: "affected" }]],
    ["only git commits", [{ version: "1da177e4c3f4", lessThan: "9a07efaa3c1e", versionType: "git", status: "affected" }]],
    ["an either/or", [{ version: "< 1.0 || > 2.0", status: "affected" }]],
    ["two lower bounds", [{ version: "> 1.0, >= 1.2", status: "affected" }]],
    ["every version", [{ version: "0", lessThan: "*", status: "affected" }]],
    ["a status we don't know", [{ version: "1.0", status: "maybe" }]],
    ["no versions at all", undefined],
    ["an empty list", []],
  ] as Array<[string, Data["versions"]]>)("%s", (_name, versions) => {
    expect(verdict(product(versions), "acme:tool", "5.0")).toBe("not known");
  });

  it("still reports the ranges it could read beside one it couldn't", () => {
    const mixed = product([{ version: "1.0", lessThan: "2.0", status: "affected" }, { version: "see advisory", status: "affected" }]);
    expect(verdict(mixed, "acme:tool", "1.5")).toBe("affected");
    expect(verdict(mixed, "acme:tool", "5.0")).toBe("not known");
  });

  it("says nothing when the maker lists the product as unaffected", () => {
    expect(makerCriteria(product(undefined, { defaultStatus: "unaffected" }))).toEqual([]);
    expect(makerCriteria(product([{ version: "1.0", status: "unaffected" }], { defaultStatus: "unaffected" }))).toEqual([]);
  });

  it("skips records that name no product, and survives malformed ones", () => {
    expect(makerCriteria(from("cve@mitre.org", { vendor: "n/a", product: "n/a", versions: [{ version: "n/a", status: "affected" }] }))).toEqual([]);
    expect(makerCriteria(undefined)).toEqual([]);
    expect(makerCriteria([{}, { affectedData: [{}, null as never] }])).toEqual([]);
  });

  it("ignores a product's commits when it also gives versions", () => {
    const both = from(
      "x",
      { vendor: "Acme", product: "Tool", defaultStatus: "unaffected", versions: [{ version: "1da177e4c3f4", lessThan: "9a07efaa3c1e", versionType: "git", status: "affected" }] },
      { vendor: "Acme", product: "Tool", defaultStatus: "unaffected", versions: [{ version: "1.0", lessThan: "1.5", versionType: "semver", status: "affected" }] },
    );
    expect(["1.2", "1.5"].map((v) => verdict(both, "acme:tool", v))).toEqual(["affected", "none found"]);
  });
});

describe("makerCriteria: what the maker says about other versions", () => {
  const product = (over: Partial<Data>) => from("maker@example.com", { vendor: "Acme", product: "Tool", ...over });

  it("takes unaffected versions out of an 'everything is affected' record", () => {
    const fixedAt = product({ defaultStatus: "affected", versions: [{ version: "2.5", lessThan: "*", status: "unaffected" }, { version: "1.9.4", lessThanOrEqual: "1.9.*", status: "unaffected" }, { version: "0", lessThan: "1.2", status: "unaffected" }] });
    expect(["1.1", "1.2", "1.9.3", "1.9.4", "2.0", "2.4.9", "2.5"].map((v) => verdict(fixedAt, "acme:tool", v))).toEqual([
      "none found", "affected", "affected", "none found", "affected", "affected", "none found",
    ]);
  });

  it("does not trust a fix inferred from an 'everything is affected' record", () => {
    const contradictory = product({ defaultStatus: "affected", versions: [{ version: "1.0", lessThan: "2.0", status: "affected" }] });
    expect(["1.5", "2.0"].map((v) => verdict(contradictory, "acme:tool", v))).toEqual(["affected", "not known"]);
  });

  it("takes backported fixes out of a wider range", () => {
    const backport = product({ defaultStatus: "unaffected", versions: [{ version: "1.0", lessThan: "3.0", status: "affected" }, { version: "1.4.9", lessThanOrEqual: "1.4.*", status: "unaffected" }, { version: "2.2", status: "unaffected" }] });
    expect(["1.4.8", "1.4.9", "1.5", "2.2", "2.2.1", "3.0"].map((v) => verdict(backport, "acme:tool", v))).toEqual(["affected", "none found", "affected", "none found", "affected", "none found"]);
  });

  it("keeps 'unknown' as not known, for listed and unlisted versions", () => {
    const listed = product({ defaultStatus: "unaffected", versions: [{ version: "1.0", lessThan: "2.0", status: "unknown" }] });
    expect(["1.5", "2.0"].map((v) => verdict(listed, "acme:tool", v))).toEqual(["not known", "none found"]);
    const unlisted = product({ defaultStatus: "unknown", versions: [{ version: "1.0", status: "affected" }, { version: "2.0", lessThan: "*", status: "unaffected" }] });
    expect(["1.0", "1.1", "2.3"].map((v) => verdict(unlisted, "acme:tool", v))).toEqual(["affected", "not known", "none found"]);
    // "Up to 1.3.9" names no fix, so what comes after it stays unknown.
    const upTo = product({ defaultStatus: "unknown", versions: [{ version: "0", lessThanOrEqual: "1.3.9", status: "affected" }] });
    expect(["1.3.9", "1.3.10"].map((v) => verdict(upTo, "acme:tool", v))).toEqual(["affected", "not known"]);
    const silent = product({ versions: [{ version: "2.0", lessThan: "*", status: "unaffected" }] });
    expect(["1.0", "2.0"].map((v) => verdict(silent, "acme:tool", v))).toEqual(["not known", "none found"]);
  });

  it("follows status changes inside a range, and won't guess when they're out of order", () => {
    const changes = (c: Array<{ at: string; status: string }>) => product({ defaultStatus: "unaffected", versions: [{ version: "1.0", lessThan: "4.0", status: "affected", changes: c }] });
    const ordered = changes([{ at: "2.0", status: "unaffected" }, { at: "3.0", status: "affected" }]);
    expect(["1.5", "2.5", "3.5", "4.0"].map((v) => verdict(ordered, "acme:tool", v))).toEqual(["affected", "none found", "affected", "none found"]);
    expect(verdict(changes([{ at: "4.0", status: "unaffected" }]), "acme:tool", "3.9")).toBe("affected");
    const jumbled = changes([{ at: "3.0", status: "unaffected" }, { at: "2.0", status: "affected" }]);
    expect(["1.5", "4.0"].map((v) => verdict(jumbled, "acme:tool", v))).toEqual(["not known", "none found"]);
  });

  it("doesn't call a version flawed when the maker lists a fix for each line from 0", () => {
    // Apple's shape (CVE-2026-114015) from a maker whose lines we haven't checked.
    const macos = from("x", { vendor: "Apple", product: "macOS", versions: ["14.8.10", "15.8.5", "26.7.5", "27.3.1"].map((lessThan) => ({ version: "0", lessThan, versionType: "custom", status: "affected" })) });
    expect(["14.8.9", "14.8.10", "26.7.5", "27.3.1"].map((v) => verdict(macos, "apple:macos", v))).toEqual(["affected", "not known", "not known", "none found"]);
  });
});

describe("makerCriteria: conventions checked per maker", () => {
  it("reads Chrome's 'from X to before X' as 'before X'", () => {
    // CVE-2026-155413: "in Google Chrome prior to 156.0.8078.47".
    const chrome = from("chrome-cve-admin@google.com", { vendor: "Google", product: "Chrome", versions: [{ version: "156.0.8078.47", lessThan: "156.0.8078.47", versionType: "custom", status: "affected" }] });
    expect(["155.0.1.1", "156.0.8078.47"].map((v) => verdict(chrome, "google:chrome", v))).toEqual(["affected", "none found"]);
  });

  it("reads Mozilla's list of fixed versions as 'everything else is affected'", () => {
    // CVE-2026-151049: "This vulnerability was fixed in Firefox 162.0.1."
    const firefox = from("security@mozilla.org", { vendor: "Mozilla", product: "Firefox", versions: [{ version: "162.0.1", lessThanOrEqual: "*", versionType: "rpm", status: "unaffected" }] });
    expect(["161.0", "162.0.1"].map((v) => verdict(firefox, "mozilla:firefox", v))).toEqual(["affected", "none found"]);
  });
});

describe("makerCriteria: names", () => {
  const keys = (d: Data) => [...new Set(makerCriteria(from("x", { versions: [{ version: "1.0", lessThan: "2.0", status: "affected" }], ...d })).map((r) => `${r.part ?? "?"}:${r.vendor}:${r.product}`))];
  it("uses the CPE names in the record when there are some", () => {
    expect(keys({ vendor: "DrayTek", product: "Vigor2960", cpes: ["cpe:2.3:o:draytek:vigor2960_firmware:*:*:*:*:*:*:*:*"] })).toEqual(["o:draytek:vigor2960_firmware"]);
    expect(keys({ vendor: "Acme", product: "Tool", cpes: ["garbage"] })).toEqual(["?:acme:tool"]);
  });

  it("maps the makers' own product names to the ones we look up", () => {
    const name = (vendor: string, product: string) => keys({ vendor, product });
    for (const p of ["Full Client", "Host", "Full Client v14.7", "Remote", "Tensor", "ONE"]) expect(name("TeamViewer", p)).toEqual(["a:teamviewer:teamviewer"]);
    expect(name("Apache Software Foundation", "Apache HTTP Server")).toEqual(["a:apache:http_server"]);
    expect(name("Google", "Chrome")).toEqual(["?:google:chrome"]);
    expect(name("DrayTek Corporation", "Vigor 2865")).toEqual(["o:draytek:vigor2865_firmware"]);
    expect(name("NETGEAR", "RAXE500")).toEqual(["o:netgear:raxe500_firmware"]);
    expect(name("TP-Link Systems Inc.", "Archer AX21 v5.46")).toEqual(["o:tp-link:archer_ax21_firmware"]);
    expect(name("TP-Link Systems Inc.", "TL-MR6400 (EU) V7")).toEqual(["o:tp-link:tl-mr6400_firmware"]);
    expect(name("Apple", "iOS and iPadOS")).toEqual(["o:apple:iphone_os", "o:apple:ipados"]);
    expect(name("Microsoft", "Windows 11 version 26H1")).toEqual(["o:microsoft:windows_11_26h1"]);
    expect(name("Veeam", "Backup and Replication")).toEqual(["a:veeam:veeam_backup_&_replication"]);
    expect(name("n/a", "PostgreSQL")).toEqual(["a:postgresql:postgresql"]);
    expect(name("Cisco", "Cisco Secure Firewall Adaptive Security Appliance (ASA) Software")).toEqual(["o:cisco:adaptive_security_appliance_software"]);
  });

  it("doesn't take a maker's other products for the one we look up", () => {
    const name = (vendor: string, product: string) => keys({ vendor, product });
    expect(name("TeamViewer", "Remote Management")).toEqual(["?:teamviewer:remote_management"]);
    expect(name("VideoLAN", "VLC for Android")).toEqual(["?:videolan:vlc_for_android"]);
    expect(name("Microsoft", "Microsoft Edge for Android")).toEqual(["?:microsoft:microsoft_edge_for_android"]);
    expect(name("Veeam", "Backup for Microsoft 365")).toEqual(["?:veeam:backup_for_microsoft_365"]);
    expect(name("Ubiquiti Inc", "UniFi OS Server")).toEqual(["?:ubiquiti_inc:unifi_os_server"]);
    expect(name("DrayTek Corporation", "VigorAP 905")).toEqual(["?:draytek_corporation:vigorap_905"]);
  });

  it("knows a CPE that names the program's own version from one that names a product line", () => {
    // CVE-2023-28002
    const fortios = from("psirt@fortinet.com", { vendor: "Fortinet", product: "FortiOS", defaultStatus: "unaffected", cpes: ["cpe:2.3:o:fortinet:fortios:7.2.3:*:*:*:*:*:*:*", "cpe:2.3:o:fortinet:fortios:7.2.2:*:*:*:*:*:*:*"], versions: [{ version: "7.2.0", lessThanOrEqual: "7.2.3", versionType: "semver", status: "affected" }] });
    expect(["7.2.1", "7.2.3", "7.2.4"].map((v) => verdict(fortios, "fortinet:fortios", v))).toEqual(["affected", "affected", "none found"]);
  });

  it("marks a product line named inside the CPE as not known, since its versions are package versions", () => {
    const rhel = from("secalert@redhat.com", { vendor: "Red Hat", product: "Red Hat Enterprise Linux 9", defaultStatus: "affected", cpes: ["cpe:/o:redhat:enterprise_linux:9"], versions: [{ version: "0:9.9p1-3.el9", lessThan: "*", versionType: "rpm", status: "unaffected" }] });
    expect(["9", "8"].map((v) => verdict(rhel, "redhat:enterprise_linux", v))).toEqual(["not known", "none found"]);
  });
});

describe("makerCriteria: platforms", () => {
  // CVE-2026-146956, macOS only.
  const mac = from("psirt@teamviewer.com", { vendor: "TeamViewer", product: "Full Client", defaultStatus: "unaffected", platforms: ["MacOS"], versions: [{ version: "15.0", lessThan: "15.85", status: "affected" }] });
  it("applies a flaw only to the platform the maker names, and says 'not known' when we can't tell", () => {
    expect(verdict(mac, "teamviewer:teamviewer", "15.80", "macos")).toBe("affected");
    expect(verdict(mac, "teamviewer:teamviewer", "15.80", "windows")).toBe("none found");
    expect(verdict(mac, "teamviewer:teamviewer", "15.80")).toBe("not known");
    expect(verdict(mac, "teamviewer:teamviewer", "15.85")).toBe("none found");
  });
  it("treats a list of everything as no limit, and a name it doesn't know as not known", () => {
    const on = (platforms: string[]) => from("x", { vendor: "Acme", product: "Tool", platforms, versions: [{ version: "1.0", lessThan: "2.0", status: "affected" }] });
    expect(verdict(on(["Windows", "MacOS", "Linux"]), "acme:tool", "1.5")).toBe("affected");
    expect(verdict(on(["Any"]), "acme:tool", "1.5")).toBe("affected");
    expect(verdict(on(["TZ80"]), "acme:tool", "1.5", "windows")).toBe("not known");
  });
  it("doesn't take a processor type or 'Default' for a platform", () => {
    const on = (...platforms: string[]) => from("x", { vendor: "Acme", product: "Tool", platforms, versions: [{ version: "1.0", lessThan: "2.0", status: "affected" }] });
    for (const p of [["ARM64-based Systems", "x64-based Systems"], ["Default"], ["Unknown"], ["64 bit"]]) expect(verdict(on(...p), "acme:tool", "1.5")).toBe("affected");
    expect(verdict(on("Linux", "x86"), "acme:tool", "1.5", "windows")).toBe("none found");
    expect(verdict(on("32-bit Systems"), "acme:tool", "1.5")).toBe("not known");
  });
});
