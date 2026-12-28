// SARIF 2.1.0 (docs.oasis-open.org/sarif/sarif/v2.1.0), which many code and web
// tools write. Never read: requests, responses, snippets of code, code flows and
// suggested code changes. A result found in a file names no system, so it is
// handed on without one and the analyst says which system it belongs to.
import type { FindingSeverity } from "../findingsView";
import type { ToolEntry } from "./read";
import { FileProblem, checkCount, dig, hostIn, isNode, listOf, oneLine, own, scoreIn, severityOfScore, stableKey, text, webPlace, wordsOnly, type Node, type Read } from "./shared";

const LEVEL = new Map<string, FindingSeverity>([["error", "high"], ["warning", "medium"], ["note", "low"], ["none", "info"]]);
const MAX_MESSAGE = 4000;

type Rule = { node: Node; about: string; fix: string; title: string };
type Rules = { find(result: Node): Rule | undefined };

const index = (v: unknown): number => (typeof v === "number" && Number.isInteger(v) ? v : -1);

function rulesOf(run: Node): Rules {
  const components = [dig(run, "tool", "driver"), ...listOf(dig(run, "tool", "extensions"))];
  const byId = new Map<string, Node>();
  for (const c of components) {
    for (const r of listOf(own(c, "rules"))) {
      const id = text(own(r, "id"));
      if (isNode(r) && id && !byId.has(id)) byId.set(id, r);
    }
  }
  const ready = new Map<Node, Rule>();
  const lookUp = (result: Node): Node | undefined => {
    const which = own(result, "rule");
    const extension = index(dig(which, "toolComponent", "index"));
    const at = Math.max(index(own(which, "index")), index(own(result, "ruleIndex")));
    const placed = at < 0 ? undefined : listOf(own(components[extension + 1], "rules"))[at];
    if (isNode(placed)) return placed;
    // "a/b/c" may be a part of the rule "a/b".
    let id = text(own(result, "ruleId")) || text(own(which, "id"));
    for (let i = 0; i < 5 && id; i++) {
      const found = byId.get(id);
      if (found) return found;
      id = id.slice(0, Math.max(0, id.lastIndexOf("/")));
    }
    return undefined;
  };
  return {
    find(result) {
      const node = lookUp(result);
      if (!node) return undefined;
      const known = ready.get(node);
      if (known) return known;
      const short = text(dig(node, "shortDescription", "text"));
      const rule = { node, title: oneLine(short || text(own(node, "name"))), about: wordsOnly(text(dig(node, "fullDescription", "text")) || short), fix: wordsOnly(text(dig(node, "help", "text"))) };
      ready.set(node, rule);
      return rule;
    },
  };
}

/** The message with its arguments filled in and its links as plain words. */
function messageOf(message: unknown, rule: Rule | undefined): string {
  const template = text(own(message, "text")) || text(dig(rule?.node, "messageStrings", text(own(message, "id")), "text"));
  const values = listOf(own(message, "arguments"));
  let room = MAX_MESSAGE;
  const filled = template.slice(0, MAX_MESSAGE).replace(/\{\{|\}\}|\{(\d{1,3})\}/g, (whole, n: string | undefined) => {
    if (n === undefined) return whole[0];
    const value = text(values[Number(n)]).slice(0, Math.max(0, Math.min(500, room)));
    room -= value.length;
    return value;
  });
  return wordsOnly(filled.replace(/(?<!\\)\[([^[\]]{1,300})\]\([^()\s]{1,300}\)/g, "$1"));
}

function severityOf(result: Node, rule: Rule | undefined, run: Node): FindingSeverity {
  const score = scoreIn(text(dig(rule?.node, "properties", "security-severity")));
  // GitHub's convention for security rules. 0.0 means the tool gave no score.
  const scored = score > 0 ? severityOfScore(score) : null;
  if (scored) return scored;
  const override = (): unknown => {
    const invocation = listOf(own(run, "invocations"))[index(dig(result, "provenance", "invocationIndex"))];
    const mine = listOf(own(invocation, "ruleConfigurationOverrides"))
      .slice(0, 200)
      .find((o) => rule !== undefined && text(dig(o, "descriptor", "id")) === text(own(rule.node, "id")));
    return dig(mine, "configuration", "level");
  };
  for (const level of [own(result, "level"), override(), dig(rule?.node, "defaultConfiguration", "level")]) {
    const known = LEVEL.get(text(level));
    if (known) return known;
  }
  return "medium"; // The specification's default is "warning".
}

/** Where a result was seen: on which system, if it says, and where on it. */
function placesOf(result: Node, run: Node): Map<string, string[]> {
  const files: string[] = [];
  const byHost = new Map<string, string[]>();
  for (const l of listOf(own(result, "locations")).slice(0, 1000)) {
    const physical = own(l, "physicalLocation");
    const artifact = own(physical, "artifactLocation");
    const uri = text(own(artifact, "uri")) || text(dig(listOf(own(run, "artifacts"))[index(own(artifact, "index"))], "location", "uri"));
    const line = index(dig(physical, "region", "startLine"));
    const host = /^https?:\/\//i.test(uri) ? hostIn(uri) : "";
    if (host) byHost.set(host, [...(byHost.get(host) ?? []), webPlace(uri)]);
    else if (uri) files.push(`${uri.slice(0, 500)}${line > 0 ? ` line ${line}` : ""}`);
    else {
      const name = listOf(own(l, "logicalLocations")).map((x) => text(own(x, "fullyQualifiedName")) || text(own(x, "name"))).find(Boolean);
      if (name) files.push(name.slice(0, 500));
    }
  }
  if (byHost.size === 0) return new Map([["", files]]);
  return new Map([...byHost].map(([host, places]) => [host, [...places, ...files]]));
}

/** Suppressed unless somebody turned the request down or hasn't answered it. */
function setAside(result: Node): boolean {
  const all = listOf(own(result, "suppressions")).filter(isNode);
  return all.length > 0 && all.every((s) => ["", "accepted"].includes(text(own(s, "status"))));
}

export function isSarif(json: Node): boolean {
  return Array.isArray(json.runs) && typeof json.version === "string";
}

export function readSarif(json: Node): Read {
  if (json.version !== "2.1.0") throw new FileProblem("That is another version of SARIF. Save it as SARIF 2.1.0 and try again.");
  const entries: (ToolEntry | null)[] = [];
  let passed = 0;
  let dismissed = 0;
  let gone = 0;
  let elsewhere = 0;
  let levelsOnly = false;
  for (const run of listOf(json.runs)) {
    if (!isNode(run)) {
      entries.push(null);
      continue;
    }
    if (!Array.isArray(run.results) && listOf(dig(run, "externalPropertyFileReferences", "results")).length) elsewhere++;
    const results = listOf(run.results);
    checkCount(entries.length + results.length);
    const rules = rulesOf(run);
    const tool = text(dig(run, "tool", "driver", "name")).slice(0, 100).toLowerCase();
    for (const r of results) {
      if (!isNode(r)) {
        entries.push(null);
        continue;
      }
      const kind = text(r.kind);
      if (kind === "pass" || kind === "notApplicable") {
        passed++;
        continue;
      }
      if (r.baselineState === "absent") {
        gone++;
        continue;
      }
      if (setAside(r)) {
        dismissed++;
        continue;
      }
      const rule = rules.find(r);
      const message = messageOf(r.message, rule);
      const title = rule?.title || message.split("\n", 1)[0] || oneLine(text(r.ruleId));
      const id = text(r.ruleId) || text(dig(r, "rule", "id")) || text(own(rule?.node, "id")) || title;
      if (!message && !rule) {
        entries.push(null);
        continue;
      }
      if (!title) {
        entries.push(null);
        continue;
      }
      // "open", "review" and "informational" aren't problems the tool is sure of.
      const severity = kind && kind !== "fail" ? "info" : severityOf(r, rule, run);
      if (!text(dig(rule?.node, "properties", "security-severity"))) levelsOnly = true;
      const suggested = listOf(r.fixes).slice(0, 20).map((f) => text(dig(f, "description", "text"))).filter(Boolean).join("\n");
      for (const [host, places] of placesOf(r, run)) {
        entries.push({ hosts: host ? [host] : [], key: stableKey(`${tool || "unnamed"}.${id}`), title, severity, cvss: "", about: rule?.about ?? "", fix: suggested ? wordsOnly(suggested) : (rule?.fix ?? ""), places, output: message });
      }
      checkCount(entries.length);
    }
  }
  return {
    entries,
    notes: [
      passed && `${passed} left out: the tool says the check passed or doesn't apply.`,
      dismissed && `${dismissed} left out: accepted or dismissed in the tool.`,
      gone && `${gone} left out: the tool says they are no longer there.`,
      elsewhere && "Some results are kept in a separate file, which this one only points to. Export them in one file to bring them in.",
      levelsOnly && "Some results only say error, warning or note. They come in as high, medium and low, so check each severity.",
    ].filter((n): n is string => Boolean(n)),
  };
}
