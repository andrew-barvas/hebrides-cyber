// @vitest-environment node
import { describe, expect, it } from "vitest";
import { BURP, NESSUS, NMAP, ZAP_JSON, ZAP_XML } from "./fixtures";
import { planImport, type ImportPlan } from "./plan";
import { readToolResults } from "./read";
import { IMPORT_CHECK_ID, MAX_FILE_BYTES, toolOf } from "./tools";

const read = (text: string) => {
  const r = readToolResults(text);
  if (!r.ok) throw new Error(r.error);
  return r.results;
};
const plan = (text: string, over: Partial<Parameters<typeof planImport>[1]> = {}): ImportPlan => planImport(read(text), { scope: ["portal.example.com"], listed: [], ...over });

describe("reading each tool's file", () => {
  it("Nessus: matches a system by its name when the scan used its address, and merges ports", () => {
    const p = plan(NESSUS);
    expect(p.tool).toBe("nessus");
    const tls = p.items.find((i) => i.checkId === "import:nessus:104743")!;
    expect(tls).toMatchObject({ host: "portal.example.com", severity: "medium", title: "TLS Version 1.0 Protocol Detection", remediation: "Enable support for TLS 1.2 and 1.3.", cvssVector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:L/A:N" });
    expect(tls.evidence).toContain("accepts TLS 1.0 & weaker");
    expect(tls.evidence).toContain("443/tcp (www)");
    expect(tls.evidence).toContain("8443/tcp (www)");
    expect(p.items.filter((i) => i.checkId === tls.checkId)).toHaveLength(1);
  });

  it("Nessus: says how many entries it couldn't read and which systems were left out", () => {
    const p = plan(NESSUS);
    expect(p.unread).toBe(1);
    expect(p.outOfScope).toEqual([{ host: "other.example.net", count: 1 }]);
  });

  it("Burp: turns its formatted text into plain text, and never takes the saved requests", () => {
    const [xss, ...rest] = plan(BURP).items;
    expect(xss).toMatchObject({ checkId: "import:burp:2097920", severity: "high", title: "Cross-site scripting (reflected)" });
    expect(xss.evidence).toContain("Input is copied into the page.\nA <script> tag would run.");
    expect(xss.evidence).toContain("The value of q is returned.");
    expect(xss.evidence).toContain("/search [q parameter]");
    expect(xss.evidence).toContain("/find [name parameter]");
    expect(xss.remediation).toBe("- Encode output.\n- Check input.");
    expect(JSON.stringify(xss)).not.toMatch(/Q29va2ll|Cookie/);
    expect(rest).toEqual([]); // The one marked a false positive in Burp stays out...
    expect(plan(BURP).markedWrong).toBe(1); // ...and is counted.
  });

  it("ZAP: reads its XML and its JSON the same way", () => {
    for (const text of [ZAP_XML, ZAP_JSON]) {
      const [csp] = plan(text).items;
      expect(csp).toMatchObject({ checkId: "import:zap:10038-1", severity: "medium", title: "CSP Header Not Set", remediation: "Set the header." });
      expect(csp.evidence).toContain("GET https://portal.example.com/a");
    }
    expect(plan(ZAP_XML).items[0].evidence).toContain("Content Security Policy isn't set.");
  });

  it("Nmap: one entry per system, listing what is open", () => {
    const { items } = plan(NMAP);
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({ checkId: "import:nmap:open-ports", host: "portal.example.com", severity: "info", ticked: true });
    expect(items[0].evidence).toContain("443/tcp https nginx 1.24.0");
    expect(items[0].evidence).toContain("22/tcp ssh");
    expect(items[0].evidence).not.toContain("25/tcp");
  });
});

describe("files it refuses", () => {
  it.each([
    ["not a results file", "hello"],
    ["another kind of XML", "<html><body/></html>"],
    ["broken XML", "<nmaprun><host></nmaprun>"],
    ["other JSON", '{"a":1}'],
    ["nothing", ""],
  ])("%s", (_what, text) => {
    expect(readToolResults(text).ok).toBe(false);
  });
  it("one that declares its own entities", () => {
    expect(readToolResults(`<!DOCTYPE nmaprun [<!ENTITY a "aaaa">]><nmaprun>&a;</nmaprun>`)).toMatchObject({ ok: false, error: expect.stringContaining("entities") });
  });
  it("but not one whose findings only mention them", () => {
    expect(plan(BURP.replace("The value of <b>q</b>", "Sent <!ENTITY x> in <b>q</b>")).items).toHaveLength(1);
  });
  it("one that is too big", () => {
    expect(readToolResults("x".repeat(MAX_FILE_BYTES + 1))).toMatchObject({ ok: false, error: expect.stringContaining("30 MB") });
  });
});

describe("the preview", () => {
  it("gives every finding an id the server takes, whatever the tool called it", () => {
    const odd = plan(NESSUS.replaceAll('pluginID="104743"', 'pluginID="a b/ü:"'));
    for (const i of [...odd.items, ...plan(BURP).items, ...plan(ZAP_XML).items, ...plan(NMAP).items]) expect(i.checkId).toMatch(IMPORT_CHECK_ID);
    expect(toolOf("import:zap:1")).toBe("OWASP ZAP");
    expect(toolOf("manual:1")).toBeNull();
  });

  it("hides what looks like a secret", () => {
    const text = JSON.stringify(plan(NESSUS));
    expect(text).not.toContain("Winter2026");
    expect(text).toContain("hidden: looks like a secret");
  });

  it("hides a secret before shortening, so half of one can't get through", () => {
    const text = NESSUS.replace("TLSv1 is enabled and password=Winter2026!", `${"x".repeat(1440)} password=correcthorsebattery2026staple`);
    expect(JSON.stringify(plan(text))).not.toContain("correcthorse");
  });

  it("leaves information-only results unticked", () => {
    expect(plan(NESSUS).items.find((i) => i.checkId.endsWith("19506"))).toMatchObject({ severity: "info", ticked: false });
  });

  it("marks what is already listed, and what only looks the same", () => {
    const listed = [
      { host: "portal.example.com", check_id: "import:nessus:104743", title: "Renamed by the analyst" },
      { host: "portal.example.com", check_id: "manual:1", title: "nessus scan information" },
    ];
    const items = plan(NESSUS, { listed }).items;
    expect(items.find((i) => i.checkId.endsWith("104743"))).toMatchObject({ state: "listed", ticked: false });
    expect(items.find((i) => i.checkId.endsWith("19506"))).toMatchObject({ state: "similar", ticked: false });
  });

  it("the same finding on another system is new", () => {
    expect(plan(NESSUS, { listed: [{ host: "b.example.com", check_id: "import:nessus:104743", title: "T" }] }).items.find((i) => i.checkId.endsWith("104743"))!.state).toBe("new");
  });

  it("puts the worst first and keeps every field within the database's limits", () => {
    const long = BURP.replace("Input is copied", "Input ".repeat(3000));
    const p = plan(long);
    expect(p.items[0].evidence.length).toBeLessThanOrEqual(4000);
    expect(p.items[0].evidence).toContain("/find [name parameter]"); // Where it was seen outlasts the tool's long explanation.
    const ranks = plan(NESSUS).items.map((i) => ["critical", "high", "medium", "low", "info"].indexOf(i.severity));
    expect(ranks).toEqual([...ranks].sort());
  });
});
