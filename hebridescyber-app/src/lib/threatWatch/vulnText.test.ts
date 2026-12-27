import { describe, expect, it } from "vitest";
import type { PublicVuln, VendorFacts } from "./publicVulns";
import { kindOf } from "./vulnKinds";
import { affectedOf, fixOf, summaryOf } from "./vulnText";

const facts = (over: Partial<VendorFacts> = {}): VendorFacts => ({ feed: "msrc", vendor: null, url: "https://v.test", exploited: false, exploitability: "less_likely", remote: true, affected: [], affectedTotal: 0, fixes: [], ...over });
const vuln = (over: Partial<PublicVuln> = {}): PublicVuln => ({
  cveId: "CVE-2026-1", vendor: "Microsoft", product: "Exchange", name: "n", kind: "code-execution", date: "2026-12-08", exploited: false, ransomware: false, score: 9.8, cwes: [], epss: null, sources: ["msrc"], description: null, vendorLinks: [], vendorFacts: [facts()], ...over,
});
const first = (over: Partial<PublicVuln>) => summaryOf(vuln(over))[0];

describe("an entry from NVD", () => {
  const nvd = (over: Partial<VendorFacts> = {}, v: Partial<PublicVuln> = {}) => vuln({ product: "Cisco Widget", sources: ["nvd"], vendorFacts: [facts({ feed: "nvd", vendor: "Cisco", exploitability: null, ...over })], ...v });
  it("gives CISA's word for an exploited one, and claims nothing for the rest", () => {
    expect(summaryOf(nvd({ exploited: true }))[0]).toBe("Attackers are using this flaw in Cisco Widget, according to CISA's assessment of it.");
    expect(summaryOf(nvd())[0]).toBe("This is a serious flaw in Cisco Widget. We haven't seen a report of attackers using it.");
    expect(summaryOf(nvd()).at(-1)).toBe("It scores 9.8 out of 10 for severity.");
  });
  it("lists the fixed versions, and says to look for one when none is given", () => {
    const fix = { kb: null, build: "1.5", restart: null, products: ["Cisco Widget"] };
    expect(fixOf(nvd({ fixes: [fix] }))).toEqual({ intro: "Update to one of these versions or later, whichever matches the one you use:", updates: ["Version 1.5: Cisco Widget"], after: [] });
    const many = Array.from({ length: 13 }, (_, i) => ({ ...fix, build: `1.${i}` }));
    expect(fixOf(nvd({ fixes: many })).after).toEqual(["There are more in Cisco's advisory."]);
    expect(fixOf(nvd({ fixes: many, vendor: "WordPress plugins" })).after).toEqual(["There are more in the plugin's advisory."]);
    expect(fixOf(nvd()).intro).toMatch(/^If you use Cisco Widget, install the vendor's security update/);
  });
});

describe("summaryOf", () => {
  it("says who reports it, what it means, how it's reached, and the score", () => {
    expect(summaryOf(vuln({ ransomware: true }))).toEqual([
      "This is a serious flaw in Exchange. Microsoft hadn't seen it used in attacks when it last updated its advisory.",
      "It could let an attacker run their own code on the affected system.",
      "It can be attacked over the network, without signing in and without anyone clicking on anything.",
      "It has been used in ransomware attacks.",
      "The vendor scores it 9.8 out of 10 for severity.",
    ]);
  });
  it("only claims what each source says about attacks", () => {
    expect(first({ sources: ["cisa"], vendorFacts: [] })).toMatch(/^Attackers are using this flaw in Exchange, according to CISA/);
    expect(first({ vendorFacts: [facts({ exploited: true })] })).toBe("Attackers are using this flaw in Exchange, according to Microsoft.");
    expect(first({ vendorFacts: [facts({ exploitability: "more_likely" })] })).toMatch(/thinks attackers are likely to try/);
    expect(first({ sources: ["oracle"], vendorFacts: [facts({ feed: "oracle" })] })).toMatch(/Oracle doesn't say whether attackers are using it/);
    expect(first({ sources: ["ncsc"], vendorFacts: [facts({ feed: "ncsc" })] })).toMatch(/\(NCSC\) has issued an alert/);
  });
  it("leaves out what isn't known", () => {
    expect(summaryOf(vuln({ kind: "other", score: null, sources: ["cisa"], vendorFacts: [] }))).toHaveLength(1);
  });
});

describe("fixOf", () => {
  it("names the vendor's updates and the restart", () => {
    const fixes = [
      { kb: "5133455", build: "15.2", restart: "yes" as const, products: ["A", "B", "C", "D", "E"] },
      { kb: null, build: "2.2.2", restart: null, products: [] },
    ];
    expect(fixOf(vuln({ vendorFacts: [facts({ fixes })] }))).toEqual({
      intro: "Install Microsoft's update for the version you use:",
      updates: ["KB5133455 (build 15.2): A, B, C, D and 1 more", "Version 2.2.2"],
      after: ["You'll need to restart afterwards."],
    });
    const many = Array.from({ length: 15 }, (_, i) => ({ kb: `${1000000 + i}`, build: null, restart: null, products: ["A"] }));
    const long = fixOf(vuln({ vendorFacts: [facts({ fixes: many })] }));
    expect([long.updates.length, long.after]).toEqual([12, ["There are more in Microsoft's advisory."]]);
  });
  it("otherwise says where the fix is, by source", () => {
    const intro = (over: Partial<PublicVuln>) => fixOf(vuln(over)).intro;
    expect(intro({})).toMatch(/Follow Microsoft's advisory/);
    expect(intro({ vendorFacts: [facts({ feed: "oracle" })] })).toMatch(/Install Oracle's latest security update for Exchange/);
    expect(intro({ sources: ["ncsc"], vendorFacts: [facts({ feed: "ncsc" })] })).toMatch(/NCSC's alert/);
    expect(intro({ sources: ["cisa"], vendorFacts: [] })).toMatch(/or stop using it until there is/);
  });
});

describe("affectedOf", () => {
  it("lists the first dozen and counts the rest", () => {
    const names = Array.from({ length: 20 }, (_, i) => `P${i}`);
    expect(affectedOf([facts(), facts({ affected: names, affectedTotal: 31 })])).toEqual({ names: names.slice(0, 12), more: 19 });
    expect(affectedOf([facts()])).toBeNull();
  });
});

describe("kindOf", () => {
  it.each([
    ["Improper Neutralization of Special Elements used in an SQL Command", "sql-injection"], ["OS Command Injection", "command-injection"], ["Missing Authentication for Critical Function", "authentication"],
    ["Authorization Bypass Through User-Controlled Key", "authorization"], ["Heap-based Buffer Overflow", "memory"], ["Unrestricted Upload of File with Dangerous Type", "file-upload"],
    ["Use of Hard-coded Credentials", "credentials"], ["Unsafe Reflection", "code-execution"], ["Observable Discrepancy", "disclosure"], ["Elevation of Privilege", "privilege"],
    ["Cross-Site Scripting and Open Redirect", "xss"], ["Improper Input Validation", "other"], [null, "other"],
  ])("%s is %s", (name, id) => expect(kindOf(name).id).toBe(id));
});
