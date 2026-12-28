// Which entries on the automatic list name something an account runs.
import { describe, expect, it } from "vitest";
import type { AssetFacts } from "./assets";
import { matchOwned, type OwnedAsset } from "./ownedMatches";
import type { PublicVuln, VendorFacts } from "./publicVulns";

const facts = (over: Partial<VendorFacts> = {}): VendorFacts => ({ feed: "nvd", vendor: "Mozilla", url: "https://example.test", exploited: false, exploitability: null, remote: false, affected: [], affectedTotal: over.affected?.length ?? 0, fixes: [], ...over });
const fix = (build: string, ...products: string[]) => ({ kb: null, build, restart: null, products });
const vuln = (over: Partial<PublicVuln> = {}): PublicVuln => ({ cveId: "CVE-2026-1000", vendor: "Mozilla", product: "Mozilla Firefox", name: "Mozilla Firefox flaw", kind: "other", date: "2026-12-20", exploited: true, ransomware: false, score: null, sources: ["cisa"], description: null, cwes: [], epss: null, vendorLinks: [], vendorFacts: [], ...over });
const asset = (kind: OwnedAsset["kind"], label: string, f: AssetFacts): OwnedAsset => ({ kind, label, facts: f });
const device = (software: Array<{ name: string; version: string }>, over: Record<string, unknown> = {}, label = "LAPTOP-1") =>
  asset("device", label, { device: { osFamily: "windows", osName: "Microsoft Windows 11 Pro", osVersion: "10.0.22631.3447", osBuild: "22631", softwareChecked: true, software, hotfixes: [], ...over } as never });
const web = (tech: string, version: string | null, packagedBy: string | null = null) => asset("web_host", "shop.example", { web: [{ tech, version, packagedBy }] });
const FIREFOX = vuln({ vendorFacts: [facts({ affected: ["Mozilla Firefox"], fixes: [fix("162", "Mozilla Firefox", "Mozilla Thunderbird")] })] });
/** "state software version fixedIn" for each asset matched. */
const states = (v: PublicVuln, ...assets: OwnedAsset[]) => matchOwned([v], assets).matches.flatMap((m) => m.assets.map((a) => [a.state, a.fixedIn]));

describe("matchOwned: the name", () => {
  it("matches installed software by the maker's name for it, and never a different product", () => {
    expect(states(FIREFOX, device([{ name: "Mozilla Firefox (x64 en-GB)", version: "161.0.1" }]))).toEqual([["behind", "162"]]);
    expect(states(FIREFOX, device([{ name: "Firefox Colour Themes", version: "1.0" }, { name: "Mozilla Maintenance Service", version: "1.0" }]))).toEqual([]);
  });

  it("matches a website's software and a named service, but a plugin is not WordPress", () => {
    expect(states(vuln({ vendor: "Apache", product: "Apache HTTP Server" }), web("Apache", "2.4.49"))).toEqual([["check", null]]);
    expect(states(vuln({ vendor: "Apache", product: "Apache HTTP Server" }), asset("service", "shop.example:80", { service: { port: 80, protocol: "tcp", service: "http", product: "Apache httpd", version: "2.4.49" } }))).toEqual([["check", null]]);
    expect(states(vuln({ vendor: "WordPress plugins", product: "Shop Helper (WordPress plugin)" }), web("WordPress", "6.4"))).toEqual([]);
  });

  it("matches office kit by the product in its catalogue name", () => {
    const v = vuln({ vendor: "Fortinet", product: "Fortinet FortiOS" });
    expect(states(v, asset("kit_item", "Office firewall", { kit: { catalogueId: "fortinet-fortigate", product: "Fortinet FortiGate firewall (FortiOS)", version: null } }))).toEqual([["check", null]]);
  });

  it("reads CISA's Chromium entries as Chrome and Edge", () => {
    expect(states(vuln({ vendor: "Google", product: "Google Chromium V8" }), device([{ name: "Google Chrome", version: "158.0.1.1" }, { name: "Microsoft Edge", version: "158.0.1.1" }]))).toHaveLength(2);
  });

  it("matches nothing when no product is named", () => {
    for (const product of ["Microsoft multiple products", "the software it names"]) expect(states(vuln({ vendor: "Microsoft", product }), device([{ name: "Microsoft multiple products", version: "1.0" }, { name: "the software it names", version: "1" }]))).toEqual([]);
  });
});

describe("matchOwned: the version", () => {
  const VCENTER = vuln({ vendor: "VMware", product: "VMware vCenter Server", vendorFacts: [facts({ vendor: "VMware", affected: ["VMware vCenter Server before 9.1.2", "VMware vCenter Server before 9.0.2.0300", "VMware vCenter Server 8.0"], fixes: [fix("9.1.2", "VMware vCenter Server"), fix("9.0.2.0300", "VMware vCenter Server"), fix("5.2.5", "VMware Cloud Foundation")] })] });
  const vc = (version: string) => states(VCENTER, device([{ name: "VMware vCenter Server", version }]));

  it("compares with the fix for the same release line, never another product's", () => {
    expect(vc("9.0.1")).toEqual([["behind", "9.0.2.0300"]]);
    expect(vc("9.1.0")).toEqual([["behind", "9.1.2"]]);
    expect(vc("9.0.2.0300")).toEqual([]);
    expect(vc("9.1.2")).toEqual([]);
  });

  it("leaves out, and counts, one that has the fix", () => {
    expect(matchOwned([FIREFOX], [device([{ name: "Mozilla Firefox (x64 en-GB)", version: "162.0" }])])).toMatchObject({ matches: [], total: 0, withFix: 1 });
  });

  it("uses the versions the maker lists as affected", () => {
    const web = vuln({ vendor: "Fortinet", product: "Fortinet FortiWeb", vendorFacts: [facts({ vendor: "Fortinet", affected: ["Fortinet FortiWeb 8.0.2 to 8.0.5", "Fortinet FortiWeb 7.6.5"] })] });
    const at = (version: string) => states(web, device([{ name: "Fortinet FortiWeb", version }]));
    expect(at("8.0.3")).toEqual([["behind", null]]);
    expect(at("7.6.5")).toEqual([["behind", null]]);
    expect(at("8.0.6")).toEqual([]);
  });

  it("asks for a check, never an answer, when the version can't settle it", () => {
    const at = (name: string, version: string) => states(FIREFOX, device([{ name, version }]));
    // ESR has its own fixed versions.
    expect(at("Mozilla Firefox ESR (x64 en-GB)", "140.7.0")).toEqual([["check", null]]);
    expect(at("Mozilla Firefox", "nightly")).toEqual([["check", null]]);
    expect(at("Mozilla Firefox", "")).toEqual([["check", null]]);
    // A distribution fixes the flaw without changing the version.
    const nginx = vuln({ vendor: "F5", product: "F5 Nginx", vendorFacts: [facts({ vendor: "F5", affected: ["F5 Nginx before 1.28.0"], fixes: [fix("1.28.0", "F5 Nginx")] })] });
    expect(states(nginx, web("Nginx", "1.18.0", "Ubuntu"))).toEqual([["check", null]]);
    expect(states(nginx, web("Nginx", "1.18.0"))).toEqual([["behind", "1.28.0"]]);
    expect(states(nginx, device([{ name: "nginx", version: "1.18.0" }], { osFamily: "linux", osName: "Ubuntu" }))).toEqual([["check", null]]);
    // The maker's list was cut short, so not being on it means nothing.
    const cut = vuln({ product: "Acme Widget", vendor: "Acme", vendorFacts: [facts({ vendor: "Acme", affected: ["Acme Widget 1.2.3"], affectedTotal: 200 })] });
    expect(states(cut, device([{ name: "Acme Widget", version: "1.2.4" }]))).toEqual([["check", null]]);
  });
});

describe("matchOwned: never calls something fixed, or behind, that might not be", () => {
  /** What happened to one installed version: "behind", "check", or "fixed" when it was counted as having the fix. */
  const kit = (product: string, version: string) => asset("kit_item", "Office kit", { kit: { catalogueId: "x", product, version } });
  const outcome = (vendor: string, product: string, affected: string[], fixes: ReturnType<typeof fix>[], owned: OwnedAsset) => {
    const r = matchOwned([vuln({ vendor, product, vendorFacts: [facts({ vendor, affected, fixes })] })], [owned]);
    return r.matches[0]?.state ?? (r.withFix ? "fixed" : "none");
  };
  const PANOS = "Palo Alto Networks PAN-OS";
  const panos = (version: string) => outcome("Palo Alto Networks", PANOS, [`${PANOS} before 11.2.4-h4`], [fix("11.2.4-h4", PANOS)], kit("Palo Alto Networks firewall (PAN-OS)", version));
  const FORTIOS = "Fortinet FortiOS";
  const fortios = (version: string, ...affected: string[]) => outcome("Fortinet", FORTIOS, affected, [], kit("Fortinet FortiGate firewall (FortiOS)", version));

  it("doesn't read a hotfix suffix as a pre-release", () => {
    expect([panos("11.2.4"), panos("11.2.4-h1"), panos("11.2.3-h9"), panos("11.2.5")]).toEqual(["check", "check", "behind", "fixed"]);
  });

  it("doesn't compare a NetScaler release line with a build", () => {
    const name = "Citrix NetScaler ADC";
    expect(outcome("Citrix", name, [`${name} before 43.56`], [fix("43.56", name)], kit("Citrix NetScaler ADC or Gateway", "14.1-47.46"))).toBe("check");
  });

  it("asks for a check on a version older than the ones the maker lists", () => {
    const listed = [`${FORTIOS} 7.4.0 to 7.4.8`, `${FORTIOS} 7.2.0 to 7.2.11`];
    expect([fortios("7.0.5", ...listed), fortios("7.2.12", ...listed), fortios("7.4.9", ...listed)]).toEqual(["check", "check", "fixed"]);
  });

  it("asks for a check when the maker's range has no usable end, or is written as a comparison", () => {
    expect(fortios("7.0.9", `${FORTIOS} from 7.0.1`)).toBe("check");
    for (const line of ["Atlassian Confluence < 8.5.4", "Atlassian Confluence >= 8.0.0"]) for (const v of ["8.5.3", "8.5.4"]) expect(outcome("Atlassian", "Atlassian Confluence", [line], [], device([{ name: "Atlassian Confluence", version: v }]))).toBe("check");
  });

  it("reads both names in \"iOS and iPadOS\"", () => {
    const both = "Apple iOS and iPadOS";
    const phone = (v: string) => outcome("Apple", both, ["Apple iPadOS before 17.7.6", `${both} before 18.4`], [fix("17.7.6", "Apple iPadOS"), fix("18.4", both)], kit("Apple iPhone or iPad (iOS / iPadOS)", v));
    expect([phone("18.3"), phone("18.4")]).toEqual(["behind", "fixed"]);
  });

  it("asks for a check between two release lines", () => {
    const name = "VMware vCenter Server";
    const at = (v: string) => outcome("VMware", name, [`${name} before 9.1.2`, `${name} before 10.0.3`], [fix("9.1.2", name), fix("10.0.3", name)], device([{ name, version: v }]));
    expect([at("9.4.0"), at("9.1.2"), at("9.1.1"), at("10.0.3")]).toEqual(["check", "fixed", "behind", "fixed"]);
  });

  it("doesn't judge companion software by the main product's version, and leaves out updaters", () => {
    const edge = (name: string) => outcome("Microsoft", "Microsoft Edge", ["Microsoft Edge (Chromium-based)"], [fix("143.0.3650.66", "Microsoft Edge (Chromium-based)")], device([{ name, version: "1.3.195.43" }]));
    expect([edge("Microsoft Edge"), edge("Microsoft Edge WebView2 Runtime"), edge("Microsoft Edge Update")]).toEqual(["behind", "check", "none"]);
    const sql = (name: string) => outcome("Microsoft", "Microsoft SQL Server", ["Microsoft SQL Server 2019 for x64-based Systems (GDR)"], [fix("15.0.2135.5", "Microsoft SQL Server 2019 for x64-based Systems (GDR)")], device([{ name, version: "15.0.2000.5" }]));
    expect([sql("Microsoft SQL Server 2019 (64-bit)"), sql("Microsoft SQL Server 2019 T-SQL Language Service")]).toEqual(["behind", "check"]);
  });
});

describe("matchOwned: Windows", () => {
  const WINDOWS = vuln({ vendor: "Microsoft", product: "Microsoft Windows", vendorFacts: [facts({ feed: "msrc", vendor: null, affected: ["Windows 11 Version 23H2 for x64-based Systems", "Windows Server 2016"], fixes: [fix("10.0.22631.4000", "Windows 11 Version 23H2 for x64-based Systems"), fix("10.0.14393.9784", "Windows Server 2016")] })] });
  const at = (osVersion: string) => states(WINDOWS, device([{ name: "Microsoft Windows Desktop Runtime - 8.0", version: "8.0.1" }], { osVersion }));

  it("compares the build with the update for that version of Windows only", () => {
    expect(at("10.0.22631.3447")).toEqual([["behind", "10.0.22631.4000"]]);
    expect(at("10.0.22631.4000")).toEqual([]);
    expect(at("10.0.26100.1")).toEqual([]);
    // Older than what Microsoft still updates: it may have no fix at all.
    expect(at("10.0.22621.3000")).toEqual([["check", null]]);
    expect(at("10.0.22631")).toEqual([["check", null]]);
  });

  it("asks for a check when only CISA has it", () => {
    expect(states(vuln({ vendor: "Microsoft", product: "Microsoft Windows" }), device([]))).toEqual([["check", null]]);
  });
});

describe("matchOwned: the list", () => {
  it("puts what is behind first, then what is used in attacks, then the newest, and leaves out threats already on the board", () => {
    const chrome = (cveId: string, over: Partial<PublicVuln>) => vuln({ cveId, vendor: "Google", product: "Google Chrome", ...over });
    const list = [chrome("CVE-2026-1", { date: "2026-12-26", exploited: false }), chrome("CVE-2026-2", { date: "2026-12-01" }), chrome("CVE-2026-3", { date: "2026-12-10" }), FIREFOX, chrome("CVE-2026-4", {})];
    const d = device([{ name: "Google Chrome", version: "158.0.1.1" }, { name: "Mozilla Firefox", version: "161.0" }]);
    const r = matchOwned(list, [d], new Set(["CVE-2026-4"]));
    expect(r.matches.map((m) => m.cveId)).toEqual(["CVE-2026-1000", "CVE-2026-3", "CVE-2026-2", "CVE-2026-1"]);
    expect(r.matches[0]).toEqual({ cveId: "CVE-2026-1000", product: "Mozilla Firefox", name: "Mozilla Firefox flaw", date: "2026-12-20", exploited: true, ransomware: false, state: "behind", assets: [{ kind: "device", label: "LAPTOP-1", software: "Mozilla Firefox", version: "161.0", state: "behind", fixedIn: "162" }], assetTotal: 1 });
  });

  it("shows a few assets and says how many there are", () => {
    const many = Array.from({ length: 30 }, (_, i) => device([{ name: "Mozilla Firefox", version: i === 29 ? "100.0" : "" }], {}, `PC-${i}`));
    const [m] = matchOwned([FIREFOX], many).matches;
    expect([m.assets.length, m.assetTotal, m.assets[0].label, m.state]).toEqual([10, 30, "PC-29", "behind"]);
  });
});
