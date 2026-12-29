// @vitest-environment node
import { describe, expect, it } from "vitest";
import { CSV_COLUMNS, csvTemplate, csvText } from "./csv";
import { CSV, GREENBONE, NUCLEI_JSONL, NUCLEI_RESULTS, SARIF } from "./fixtures";
import { planImport, type ImportPlan } from "./plan";
import { readToolResults } from "./read";
import { IMPORT_CHECK_ID, TOOL_NAMES, toolOf } from "./tools";

const HOST = "portal.example.com";
const read = (text: string) => {
  const r = readToolResults(text);
  if (!r.ok) throw new Error(r.error);
  return r.results;
};
const plan = (file: string | object, over: Partial<Parameters<typeof planImport>[1]> = {}): ImportPlan => planImport(read(typeof file === "string" ? file : JSON.stringify(file)), { scope: [HOST], listed: [], ...over });
const titled = (p: ImportPlan, title: string | RegExp) => p.items.find((i) => (typeof title === "string" ? i.title === title : title.test(i.title)))!;
const sarif = (run: object) => ({ version: "2.1.0", runs: [{ tool: { driver: { name: "T" } }, ...run }] });

describe("SARIF", () => {
  it("files a result under its web address, and never guesses for one without", () => {
    const p = plan(SARIF);
    expect(p.tool).toBe("sarif");
    expect(p.items.map((i) => i.title)).toEqual(["No policy is set."]);
    expect(p.items[0]).toMatchObject({ host: HOST, severity: "medium" });
    expect(p.items[0].evidence).toContain("https://portal.example.com/login (parameters: next)");
    expect(p.noSystem).toBe(3);
  });

  it("uses the system the analyst chose for those, if it is in scope", () => {
    const p = plan(SARIF, { noSystemHost: HOST });
    expect(p.noSystem).toBe(3);
    const sql = titled(p, "About js/sql");
    expect(sql).toMatchObject({ host: HOST, severity: "critical", ticked: true });
    expect(sql.evidence).toContain("- src/db.js line 12\n- src/user.js line 40");
    expect(sql.evidence).toContain("A query is built from q.");
    expect(sql.evidence).toContain("Input reaches a query.");
    expect(sql.remediation).toContain("Use parameters.");
    expect(titled(p, "About js/log")).toMatchObject({ severity: "low" });
    expect(titled(p, "About js/log").evidence).toContain("Logs a name with {braces}.");
    expect(plan(SARIF, { noSystemHost: "other.example.net" }).items).toHaveLength(1);
  });

  it("counts what it leaves out", () => {
    const p = plan(SARIF);
    expect(p.unread).toBe(1);
    expect(p.notes.join(" ")).toMatch(/1 left out: the tool says the check passed/);
    expect(p.notes.join(" ")).toMatch(/1 left out: accepted or dismissed/);
  });

  it("leaves out requests, responses, code and suggested code changes", () => {
    expect(JSON.stringify(plan(SARIF, { noSystemHost: HOST }))).not.toMatch(/RAW-|SNIPPET|REPLACEMENT|EXPLOIT-SAMPLE|PAYLOAD/);
  });

  it("keeps two tools' rules apart, and finds rules kept in an extension", () => {
    const run = (name: string) => ({ tool: { driver: { name }, extensions: [{ name: "pack", rules: [{ id: "x", name: "FromExtension" }, { id: "1", name: "Right" }] }] }, results: [{ ruleId: "1", rule: { index: 1, toolComponent: { index: 0 } }, message: { text: "m" } }] });
    const p = plan({ version: "2.1.0", runs: [run("One"), run("Two")] }, { noSystemHost: HOST });
    expect(p.items.map((i) => i.title)).toEqual(["Right", "Right"]);
    expect(new Set(p.items.map((i) => i.checkId)).size).toBe(2);
  });

  it("splits a result seen on two systems", () => {
    const at = (uri: string) => ({ physicalLocation: { artifactLocation: { uri } } });
    const p = plan(sarif({ results: [{ ruleId: "a", message: { text: "m" }, locations: [at("https://portal.example.com/"), at("https://other.example.net/secret-page")] }] }));
    expect(p.items).toHaveLength(1);
    expect(p.items[0].evidence).not.toContain("other.example.net");
    expect(p.outOfScope).toEqual([{ host: "other.example.net", count: 1 }]);
  });

  it("refuses other versions by name", () => {
    expect(readToolResults(JSON.stringify({ version: "2.0.0", runs: [] }))).toMatchObject({ ok: false, error: expect.stringContaining("2.1.0") });
  });
});

describe("Nuclei", () => {
  it("reads JSON lines and a JSON array the same way", () => {
    const lines = plan(NUCLEI_JSONL);
    expect(lines.tool).toBe("nuclei");
    expect(plan(NUCLEI_RESULTS)).toEqual(lines);
    const frame = titled(lines, "Missing Headers (x-frame-options)");
    expect(frame).toMatchObject({ host: HOST, checkId: "import:nuclei:missing-headers.x-frame-options", severity: "low", remediation: "Set the header.", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N" });
    expect(frame.evidence).toContain("https://portal.example.com/a (parameters: q)");
    expect(frame.evidence).toContain("A header isn't set.\nPages can be framed.");
    expect(titled(lines, "Missing Headers (referrer-policy)")).toBeDefined();
    expect(titled(lines, "Old TLS").host).toBe(HOST);
  });

  it("goes by where it matched, not by what it was pointed at", () => {
    expect(plan(NUCLEI_JSONL).outOfScope).toEqual([{ host: "other.example.net", count: 1 }]);
  });

  it("doesn't take the DNS server that answered for the system it is about", () => {
    const p = plan([{ "template-id": "caa", info: { name: "CAA", severity: "info" }, type: "dns", host: "other.example.net", "matched-at": "other.example.net", ip: "192.0.2.53" }], { scope: ["192.0.2.53"] });
    expect(p).toMatchObject({ items: [], outOfScope: [{ host: "other.example.net", count: 1 }] });
  });

  it("counts what it leaves out, and a line that is cut short", () => {
    const p = plan(`${NUCLEI_JSONL}{"template-id":"cut`);
    expect(p.unread).toBe(2);
    expect(p.notes.join(" ")).toMatch(/1 left out: the template didn't match/);
  });

  it("never brings in requests, responses, commands, payloads or extracted text", () => {
    const text = JSON.stringify(read(NUCLEI_JSONL)) + JSON.stringify(plan(NUCLEI_JSONL));
    expect(text).not.toMatch(/RAW-|CURL-COMMAND|curl|EXTRACTED|PAYLOAD|ANALYZER|RU5DT0RFRA|Cookie/);
  });

  it("asks which system a scanned file belongs to", () => {
    const p = plan([{ "template-id": "key", info: { name: "Key in a file", severity: "high" }, type: "file", host: "/srv/app/config.js", "matched-at": "/srv/app/config.js" }]);
    expect(p).toMatchObject({ items: [], noSystem: 1, outOfScope: [] });
  });

  it("reads a scan that found nothing", () => {
    expect(plan("[]").items).toEqual([]);
  });
});

describe("Greenbone", () => {
  it("reads new and old reports", () => {
    const p = plan(GREENBONE);
    expect(p.tool).toBe("greenbone");
    const lib = titled(p, "Old Library");
    expect(lib).toMatchObject({ host: HOST, checkId: "import:greenbone:1.3.6.1.4.1.25623.1.0.1", severity: "critical", remediation: "Update to 2.0.", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" });
    expect(lib.evidence).toContain("443/tcp");
    expect(lib.evidence).toContain("Installed version: 1.0 & older");
    expect(lib.evidence).toContain("The library is out of date.\nA a|b bug.\nIt can be taken over.");
    expect(titled(p, "Older Report")).toMatchObject({ severity: "medium", remediation: "Turn it off.", cvssVector: null });
    expect(titled(p, "Just a log")).toMatchObject({ severity: "info", ticked: false });
    expect(p).toMatchObject({ markedWrong: 1, unread: 1, outOfScope: [{ host: "198.51.100.7", count: 1 }] });
    expect(p.notes.join(" ")).toMatch(/1 has a CVSS score that isn't version 3 or 4/);
  });

  it("keeps a 4.0 score when there is no version 3 one", () => {
    const four = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
    const report = (more: string) => GREENBONE.replace("<value>CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</value>", `<value>AV:N/AC:L/Au:N/C:P/I:N/A:N</value></severity><severity><value>${four}</value>${more}`).replace("cvss_base_vector=CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H|", "");
    expect(titled(plan(report("")), "Old Library").cvssVector).toBe(four);
    const three = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
    expect(titled(plan(report(`</severity><severity><value>${three}</value>`)), "Old Library").cvssVector).toBe(three);
  });

  it("shows a system it can't match by name, rather than calling it unreadable", () => {
    expect(plan(GREENBONE.replace("198.51.100.7", "2001:db8::7")).outOfScope).toEqual([{ host: "2001:db8::7", count: 1 }]);
  });

  it("reads one saved from the management protocol, and refuses other reports", () => {
    expect(plan(`<get_reports_response status="200">${GREENBONE}</get_reports_response>`).items).toHaveLength(3);
    expect(readToolResults("<report><name>Quarterly</name></report>").ok).toBe(false);
  });

  it("refuses one that declares its own entities", () => {
    expect(readToolResults(`<!DOCTYPE report [<!ENTITY a "b">]>${GREENBONE}`)).toMatchObject({ ok: false, error: expect.stringContaining("entities") });
  });
});

describe("a spreadsheet saved as CSV", () => {
  it("handles quotes, commas and line breaks inside a cell", () => {
    const p = plan(CSV);
    expect(p.tool).toBe("csv");
    const weak = titled(p, 'Weak "admin" page');
    expect(weak).toMatchObject({ host: HOST, severity: "high", remediation: "Limit who can reach it.", cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" });
    expect(weak.evidence).toBe("Evidence:\nSeen on 1 March.\n\nFirst line, with a comma.\nSecond line.");
    expect(p).toMatchObject({ unread: 1, noSystem: 1, outOfScope: [{ host: "other.example.net", count: 1 }] });
    expect(p.notes.join(" ")).toMatch(/Rows that couldn't be read: 3\./);
    expect(titled(p, "Old cookie").cvssVector).toBeNull();
  });

  it("keeps a CVSS 4.0 vector, leaving off anything after the base metrics", () => {
    const base = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
    const p = plan(`System,Title,Severity,CVSS vector\n${HOST},Newer score,High,${base}/E:P/CR:H`);
    expect(titled(p, "Newer score").cvssVector).toBe(base);
    expect(p.notes.join(" ")).not.toContain("CVSS");
  });

  it.each([
    ["a byte-order mark", (t: string) => `\uFEFF${t}`],
    ["Windows line endings", (t: string) => t.replaceAll("\n", "\r\n")],
    ["semicolons", () => `Title;Severity;System\n"a; b";low;${HOST}\nWeak "admin" page;high;${HOST}`],
    ["a separator line", () => `sep=;\nTitle;Severity;System\nWeak "admin" page;high;${HOST}`],
    ["tabs", () => `Title\tSeverity\tSystem\nWeak "admin" page\thigh\t${HOST}`],
    ["columns in any order and case", () => `SEVERITY, title ,system\nhigh,"Weak ""admin"" page",${HOST}\n\n,,\n`],
  ])("%s", (_what, change) => {
    expect(titled(plan(change(CSV)), 'Weak "admin" page')).toMatchObject({ host: HOST, severity: "high" });
  });

  it("keeps every description when one problem has several rows", () => {
    const p = plan(`system,title,severity,description,fix\n${HOST},Same,low,One,Do this\n${HOST},same,high,Two,Do that`);
    expect(p.items).toHaveLength(1);
    expect(p.items[0]).toMatchObject({ severity: "high", evidence: "One\nTwo", remediation: "Do this\nDo that" });
  });

  it("gives different titles different ids, the same every time", () => {
    const ids = (rows: string[]) => plan(`system,title,severity\n${rows.map((t) => `${HOST},${t},low`).join("\n")}`).items.map((i) => i.checkId);
    const long = "x".repeat(200);
    const once = ids(["a/b", "a-b", "a b", "日本", "中国", `${long}1`, `${long}2`]);
    expect(new Set(once).size).toBe(7);
    for (const id of once) expect(id).toMatch(IMPORT_CHECK_ID);
    expect(ids(["a/b"])[0]).toBe(plan(`system,title,severity\n${HOST},A/B ,low`).items[0].checkId);
  });

  it("names columns it doesn't know, and rows with too many cells", () => {
    const p = plan(`system,title,severity,owner\n${HOST},A,low,Jo\n${HOST},B, with a comma,low,Jo`);
    expect(p.items).toHaveLength(1);
    expect(p.unread).toBe(1);
    expect(p.notes.join(" ")).toMatch(/Columns not brought in: owner\./);
  });

  it.each([
    ["no severity column", "system,title\na,b", "severity"],
    ["a column twice", "title,severity,title\na,low,b", "twice"],
    ["a quote that never closes", `title,severity\n"a,low\nb,low`, "row 2"],
    ["the wrong text encoding", "title,severity\nCaf\uFFFD,low", "UTF-8"],
  ])("says what is wrong: %s", (_what, text, says) => {
    expect(readToolResults(text)).toMatchObject({ ok: false, error: expect.stringContaining(says) });
  });

  it("offers an empty template it can read back", () => {
    expect(csvTemplate()).toBe("\uFEFFSystem,Title,Severity,CVSS vector,Description,Fix,Evidence\r\n");
    expect(read(csvTemplate())).toMatchObject({ tool: "csv", entries: [], unread: 0, notes: [] });
    expect(CSV_COLUMNS).toHaveLength(7);
  });

  it.each(["=1+1", "+1", "-1", "@SUM(A1)", "\t=1", 'a;=1"'])("never writes a cell a spreadsheet would run: %s", (cell) => {
    const line = csvText([[cell]]).slice(1);
    expect(line).toMatch(/^(?:'|"')|^"a;/);
  });
});

describe("every new format", () => {
  const FILES = { sarif: JSON.stringify(SARIF), nuclei: NUCLEI_JSONL, greenbone: GREENBONE, csv: CSV };

  it.each(Object.entries(FILES))("%s: gives ids the server takes, and nothing new the second time", (tool, text) => {
    const first = plan(text, { noSystemHost: HOST }).items;
    expect(first.length).toBeGreaterThan(0);
    for (const i of first) {
      expect(i.checkId).toMatch(IMPORT_CHECK_ID);
      expect(toolOf(i.checkId)).toBe(TOOL_NAMES[tool as keyof typeof TOOL_NAMES]);
    }
    const again = plan(text, { noSystemHost: HOST, listed: first.map((i) => ({ host: i.host, check_id: i.checkId, title: "Edited" })) }).items;
    expect(again.every((i) => i.state === "listed" && !i.ticked)).toBe(true);
  });

  it("takes raw requests, responses and commands out of ordinary text", () => {
    const raw = "Found it.\n$ curl -k https://portal.example.com/x\nStill true.\nGET /x HTTP/1.1\nCookie: SESSION-VALUE";
    const files = [
      sarif({ results: [{ ruleId: "a", message: { text: raw } }] }),
      [{ "template-id": "a", info: { name: "A", severity: "low", description: raw }, host: HOST }],
      GREENBONE.replaceAll("Installed version", `${raw}\nInstalled version`),
      `system,title,severity,evidence\n${HOST},A,low,"${raw}"`,
    ];
    for (const f of files) {
      const text = JSON.stringify(plan(f, { noSystemHost: HOST }));
      expect(text).toContain("Still true.");
      expect(text).toContain("[request or response left out]");
      expect(text).not.toMatch(/curl|SESSION-VALUE|HTTP\/1/);
    }
  });

  it("tidies text the tool wrapped or repeated", () => {
    const p = plan(GREENBONE.replaceAll("Old Library", "Old\n            Library").replaceAll("Installed version", "Same line\n   Same line\n      Installed   version"));
    expect(titled(p, "Old Library").evidence).toContain("\nSame line\nInstalled version: 1.0");
    expect(titled(p, "Old Library").evidence).not.toContain("Same line\nSame line");
  });

  it("hides secrets", () => {
    for (const f of [sarif({ results: [{ ruleId: "a", message: { text: "password=Winter2026!" } }] }), `title,severity,evidence\nA,low,password=Winter2026!`]) {
      expect(JSON.stringify(plan(f, { noSystemHost: HOST }))).not.toContain("Winter2026");
    }
  });
});

describe("files made to cause trouble", () => {
  const odd: unknown[] = [null, 1, "x", [], {}, true, { toString: 1 }];
  const quick = (text: string) => {
    const start = performance.now();
    const r = readToolResults(text);
    if (r.ok) planImport(r.results, { scope: [HOST], listed: [], noSystemHost: HOST });
    expect(performance.now() - start).toBeLessThan(8000);
    return r;
  };

  it("wrong types everywhere are counted, not trusted", () => {
    for (const v of odd) {
      expect(read(JSON.stringify(sarif({ results: [{ ruleId: v, level: v, message: v, locations: v, suppressions: v }] }))).entries.every((e) => typeof e.title === "string")).toBe(true);
      expect(readToolResults(JSON.stringify({ version: "2.1.0", runs: [v] })).ok).toBe(true);
      expect(read(JSON.stringify([{ "template-id": "a", info: v, host: v }]))).toMatchObject({ entries: [], unread: 1 });
    }
    expect(read(JSON.stringify([...odd, ...NUCLEI_RESULTS])).unread).toBe(8);
  });

  it("names that every object has mean nothing", () => {
    for (const name of ["constructor", "__proto__", "toString", "hasOwnProperty"]) {
      expect(read(`[{"template-id":"a","host":"${HOST}","info":{"name":"A","severity":"${name}"}}]`).entries).toEqual([]);
      expect(read(`title,severity\nA,${name}`).entries).toEqual([]);
      const one = read(`{"version":"2.1.0","__proto__":{"x":1},"runs":[{"tool":{"driver":{"name":"T"}},"results":[{"ruleId":"${name}","level":"${name}","message":{"id":"${name}","text":"M"}}]}]}`);
      expect(one.entries[0]).toMatchObject({ title: "M", severity: "medium" });
    }
    expect(({} as Record<string, unknown>).x).toBeUndefined();
  });

  it("very deep files", () => {
    quick(`${"[".repeat(500_000)}${"]".repeat(500_000)}`);
    quick(`{"version":"2.1.0","runs":${"[".repeat(500_000)}${"]".repeat(500_000)}}`);
    expect(quick(`<report><report><results>${"<result>".repeat(5000)}`).ok).toBe(false);
  });

  it("too many results", () => {
    const many = 50_001;
    for (const text of [`[${'{"template-id":"a"},'.repeat(many)}{}]`, '{"template-id":"a"}\n'.repeat(many), `title,severity\n${"a,low\n".repeat(many)}`, JSON.stringify(sarif({ results: Array.from({ length: many }, () => ({})) }))]) {
      expect(quick(text)).toMatchObject({ ok: false, error: expect.stringContaining("50,000") });
    }
  });

  it("text that is slow to search", () => {
    const n = 400_000;
    for (const text of ["[".repeat(n), "[a](".repeat(n / 4), "{0}".repeat(n / 3), "eyJ-".repeat(n / 4), "a.".repeat(n / 2), "```\n".repeat(n / 4), "GET ".repeat(n / 4), "|a=".repeat(n / 3), " ".repeat(n), "/".repeat(n)]) {
      quick(JSON.stringify(sarif({ results: [{ ruleId: text, message: { text, arguments: [text] }, locations: [{ physicalLocation: { artifactLocation: { uri: `https://${HOST}/${text}` } } }] }] })));
      quick(JSON.stringify([{ "template-id": text, info: { name: text, description: text, severity: "low" }, "matched-at": text }]));
      quick(GREENBONE.replace("summary=", `summary=${text}`));
      quick(`system,title,severity,evidence\n${HOST},"${text}",low,"${text}"`);
    }
  }, 60_000);

  it("one long rule shared by thousands of results", () => {
    const long = "eyJ-".repeat(3000);
    quick(JSON.stringify(sarif({ tool: { driver: { name: "T", rules: [{ id: "a", help: { text: long }, fullDescription: { text: long } }] } }, results: Array.from({ length: 20_000 }, () => ({ ruleId: "a", message: { text: "m" } })) })));
  }, 20_000);

  it("a separator or quote repeated without end", () => {
    expect(quick(`title,severity${",".repeat(2_000_000)}`).ok).toBe(false);
    expect(quick(`title,severity\n${'"'.repeat(2_000_001)}`).ok).toBe(false);
    expect(quick('"'.repeat(2_000_001)).ok).toBe(false);
  });
});
