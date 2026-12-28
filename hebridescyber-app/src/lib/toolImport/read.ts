// Reads the results file of a tester's own tool: Nessus, Burp Suite, OWASP ZAP and
// Nmap here, the others in sarif.ts, nuclei.ts, greenbone.ts and csv.ts. It runs in the admin's browser and the file is never uploaded, because it
// usually holds other systems' details, whole requests and passwords. plan.ts
// decides what can be brought in; the server checks that again.
//
// Burp's saved requests and responses are never read.
import { XMLParser } from "fast-xml-parser";
import { decodeEntities } from "../phishing/sanitise";
import type { FindingSeverity } from "../findingsView";
import { readCsv } from "./csv";
import { greenboneResults, readGreenbone } from "./greenbone";
import { isNuclei, nucleiLines, readNuclei } from "./nuclei";
import { isSarif, readSarif } from "./sarif";
import { FileProblem, checkCount, isNode, type Node, type Read } from "./shared";
import { MAX_FILE_BYTES, type ToolId } from "./tools";

/** One line of a tool's results: one problem, on one system, in one place. */
export type ToolEntry = {
  /** Every name the tool gives the system, the likeliest first. Empty when the file doesn't say which system it is. */
  hosts: string[];
  /** The tool's own id for this kind of problem. */
  key: string;
  title: string;
  severity: FindingSeverity;
  cvss: string;
  about: string;
  fix: string;
  /** Where on the system it was seen. */
  places: string[];
  /** What the tool printed. */
  output: string;
};
export type ToolResults = { tool: ToolId; entries: ToolEntry[]; /** Entries with no name, system or severity. */ unread: number; /** Marked a false positive in the tool. */ markedWrong: number; /** What else the analyst should know about the file, in whole sentences. */ notes: string[] };

const MANY = new Set(["ReportHost", "ReportItem", "tag", "issue", "site", "alertitem", "instance", "host", "port", "address", "hostname", "report", "result"]);

/** Entities are left alone here and decoded one level at a time below, so a file can't define its own. */
const parser = new XMLParser({ ignoreAttributes: false, attributeNamePrefix: "@", parseTagValue: false, parseAttributeValue: false, processEntities: false, cdataPropName: "#cdata", isArray: (name) => MANY.has(name) });

const list = (v: unknown): Node[] => (Array.isArray(v) ? v : v === undefined ? [] : [v]).filter(isNode);
const at = (v: unknown, ...path: string[]): unknown => path.reduce<unknown>((n, k) => (isNode(n) ? n[k] : undefined), v);

/** The words of an element or attribute, whichever way the file wrote them. */
function words(v: unknown): string {
  if (typeof v === "string") return decodeEntities(v).trim();
  if (typeof v === "number") return String(v);
  if (Array.isArray(v)) return v.map(words).filter(Boolean).join("\n");
  if (!isNode(v)) return "";
  const cdata = v["#cdata"];
  const raw = Array.isArray(cdata) ? cdata.join("") : typeof cdata === "string" ? cdata : "";
  return [raw.trim(), words(v["#text"])].filter(Boolean).join("\n");
}

const BREAK_AFTER = new Set(["br", "/p", "/li", "/div", "/tr", "/ul", "/ol", "/pre", "/table", "/h1", "/h2", "/h3", "/h4"]);

/** Formatted text as plain text. Only ever shown as text, never as a page. */
export function plainText(whole: string): string {
  const html = whole.slice(0, 40_000);
  let out = "";
  let i = 0;
  while (i < html.length) {
    const tag = html[i] === "<" ? /^<(\/?[a-z][a-z0-9]*)\b/i.exec(html.slice(i, i + 16)) : null;
    const end = tag ? html.indexOf(">", i) : -1;
    if (!tag || end === -1) {
      out += html[i++];
      continue;
    }
    const name = tag[1].toLowerCase();
    if (BREAK_AFTER.has(name)) out += "\n";
    else if (name === "li") out += "- ";
    i = end + 1;
  }
  return decodeEntities(out)
    .split("\n")
    .map((l) => l.replace(/[ \t]+/g, " ").trim())
    .filter(Boolean)
    .join("\n");
}

const hostOf = (url: string): string => {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
};

const unique = (names: string[]) => [...new Set(names.map((n) => n.trim().toLowerCase().replace(/\.$/, "")).filter(Boolean))];

const LEVELS: readonly FindingSeverity[] = ["info", "low", "medium", "high", "critical"];

function readNessus(root: Node): Read {
  return {
    entries: list(at(root, "NessusClientData_v2", "Report")).flatMap((r) => list(r.ReportHost)).flatMap((h) => {
      const tags = list(at(h, "HostProperties", "tag"));
      const tag = (name: string) => words(tags.find((t) => t["@name"] === name));
      const hosts = unique([tag("host-fqdn"), words(h["@name"]), tag("host-ip")]);
      return list(h.ReportItem).map((i) => {
        const title = words(i["@pluginName"]);
        const severity = LEVELS[Number(words(i["@severity"]) || NaN)];
        const port = words(i["@port"]);
        const service = words(i["@svc_name"]);
        if (!title || !severity || !hosts.length) return null;
        return {
          hosts,
          key: words(i["@pluginID"]) || title,
          title,
          severity,
          cvss: words(i.cvss3_vector),
          about: words(i.description) || words(i.synopsis),
          fix: words(i.solution),
          places: port && port !== "0" ? [`${port}/${words(i["@protocol"]) || "tcp"}${service ? ` (${service})` : ""}`] : [],
          output: words(i.plugin_output),
        };
      });
    }),
  };
}

const BURP_SEVERITY = new Map<string, FindingSeverity>([["high", "high"], ["medium", "medium"], ["low", "low"], ["information", "info"]]);

function readBurp(root: Node): Read {
  const issues = list(at(root, "issues", "issue"));
  const real = issues.filter((i) => words(i.severity).toLowerCase() !== "false positive");
  return {
    markedWrong: issues.length - real.length,
    entries: real
      .map((i) => {
        const [host] = list(i.host);
        const url = words(host ?? (Array.isArray(i.host) ? i.host[0] : i.host));
        const hosts = unique([hostOf(url), words(host?.["@ip"])]);
        const title = words(i.name);
        const severity = BURP_SEVERITY.get(words(i.severity).toLowerCase());
        if (!title || !severity || !hosts.length) return null;
        const place = words(i.location) || words(i.path);
        return {
          hosts,
          key: words(i.type) || title,
          title,
          severity,
          cvss: "",
          about: plainText(words(i.issueBackground)),
          fix: plainText([words(i.remediationDetail), words(i.remediationBackground)].filter(Boolean).join("<br>")),
          places: place ? [place] : [],
          output: plainText(words(i.issueDetail)),
        };
      }),
  };
}

/** The XML and JSON reports hold the same things under slightly different names. */
function zapSite(site: Node, alerts: Node[]): (ToolEntry | null)[] {
  const hosts = unique([words(site["@host"]), hostOf(words(site["@name"]))]);
  return alerts.map((a) => {
    const title = words(a.name) || words(a.alert);
    const severity = LEVELS.slice(0, 4)[Number(words(a.riskcode) || NaN)];
    if (!title || !severity || !hosts.length) return null;
    const instances = Array.isArray(a.instances) ? list(a.instances) : list(at(a, "instances", "instance"));
    return {
      hosts,
      key: words(a.alertRef) || words(a.pluginid) || title,
      title,
      severity,
      cvss: "",
      about: plainText(words(a.desc)),
      fix: plainText(words(a.solution)),
      places: instances.map((n) => [words(n.method), words(n.uri), words(n.param) && `(${words(n.param)})`].filter(Boolean).join(" ")).filter(Boolean),
      output: "",
    };
  });
}

function readNmap(root: Node): Read {
  const hosts = list(at(root, "nmaprun", "host")).map((h): ToolEntry | null | undefined => {
    const names = unique([...list(at(h, "hostnames", "hostname")).map((n) => words(n["@name"])), ...list(h.address).filter((a) => a["@addrtype"] !== "mac").map((a) => words(a["@addr"]))]);
    const open = list(at(h, "ports", "port")).filter((p) => at(p, "state", "@state") === "open");
    if (!open.length) return undefined;
    if (!names.length) return null;
    const service = (p: Node, k: string) => words(at(p, "service", k));
    return {
      hosts: names,
      key: "open-ports",
      title: "Open network ports",
      severity: "info",
      cvss: "",
      about: "These ports answered from where the scan was run.",
      fix: "Close any port that doesn't need to be reachable from there, and limit who can reach the rest.",
      places: open.map((p) => [`${words(p["@portid"])}/${words(p["@protocol"])}`, service(p, "@name"), service(p, "@product"), service(p, "@version")].filter(Boolean).join(" ")),
      output: "",
    };
  });
  return { entries: hosts.filter((h) => h !== undefined) };
}

const NOT_KNOWN = "This isn't a results file we can read. Use a Nessus .nessus file, Burp Suite issues saved as XML, a ZAP report in XML or JSON, Nmap's XML output, Nuclei's JSON, a Greenbone report in XML, a SARIF 2.1.0 file, or a spreadsheet saved as CSV from our template.";

const XML = { words, list, at };

function readJson(text: string): { tool: ToolId; read: Read } | null {
  let json: unknown;
  try {
    json = JSON.parse(text);
  } catch (error) {
    const lines = nucleiLines(text);
    if (!lines) throw error;
    return { tool: "nuclei", read: readNuclei(lines) };
  }
  // Nuclei writes an empty list when it found nothing.
  if (Array.isArray(json)) {
    checkCount(json.length);
    return json.length === 0 || json.some(isNuclei) ? { tool: "nuclei", read: readNuclei(json) } : null;
  }
  if (!isNode(json)) return null;
  if (isNuclei(json)) return { tool: "nuclei", read: readNuclei([json]) };
  if (isSarif(json)) return { tool: "sarif", read: readSarif(json) };
  if (!Array.isArray(json.site)) return null;
  return { tool: "zap", read: { entries: list(json.site).flatMap((s) => zapSite(s, list(s.alerts))) } };
}

function readAny(text: string): { tool: ToolId; read: Read } | null {
  const first = /\S/.exec(text)?.[0];
  if (first === "{" || first === "[") return readJson(text);
  if (first !== "<") {
    const read = readCsv(text);
    return read && { tool: "csv", read };
  }
  const root = parser.parse(text, true) as Node;
  if ("NessusClientData_v2" in root) return { tool: "nessus", read: readNessus(root) };
  if ("issues" in root) return { tool: "burp", read: readBurp(root) };
  if ("OWASPZAPReport" in root) return { tool: "zap", read: { entries: list(at(root, "OWASPZAPReport", "site")).flatMap((s) => zapSite(s, list(at(s, "alerts", "alertitem")))) } };
  if ("nmaprun" in root) return { tool: "nmap", read: readNmap(root) };
  const results = greenboneResults(root, XML);
  return results && { tool: "greenbone", read: readGreenbone(results, XML) };
}

export function readToolResults(text: string): { ok: true; results: ToolResults } | { ok: false; error: string } {
  if (text.length > MAX_FILE_BYTES) return { ok: false, error: "That file is over 30 MB. Export fewer systems at a time." };
  // Only what comes before the first element: a finding may quote one.
  if (/<!ENTITY/i.test(text.slice(0, Math.max(0, text.search(/<[A-Za-z]/))))) return { ok: false, error: "That file declares its own XML entities, which results files don't need, so it wasn't read." };
  try {
    const found = readAny(text.replace(/^\uFEFF/, ""));
    if (!found) return { ok: false, error: NOT_KNOWN };
    checkCount(found.read.entries.length);
    const entries = found.read.entries.filter((e) => e !== null);
    return { ok: true, results: { tool: found.tool, entries, unread: found.read.entries.length - entries.length, markedWrong: found.read.markedWrong ?? 0, notes: found.read.notes ?? [] } };
  } catch (error) {
    if (error instanceof FileProblem) return { ok: false, error: error.message };
    return { ok: false, error: `That file is damaged or cut short. ${NOT_KNOWN}` };
  }
}
