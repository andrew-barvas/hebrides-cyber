import { describe, it, expect } from "vitest";
import YAML from "yaml";
import { MAX_REQUESTS_PER_TEMPLATE, MAX_TEMPLATE_BYTES, validateCustomTemplate, withDefaultAuthor } from "./customNucleiTemplates";

const base = (http: string, extra = "") => `id: internal-admin-exposed
info:
  name: Internal admin reachable
  severity: HIGH
${extra}${http}`;

const GOOD_HTTP = `http:
  - method: GET
    path:
      - "{{BaseURL}}/internal-admin"
    matchers:
      - type: status
        status:
          - 200
      - type: word
        words:
          - "Admin console"
`;

const problems = (yaml: string) => {
  const r = validateCustomTemplate(yaml);
  return r.ok ? [] : r.errors;
};

describe("validateCustomTemplate: accepts", () => {
  it("a plain HTTP template, normalising the severity", () => {
    expect(validateCustomTemplate(base(GOOD_HTTP))).toEqual({ ok: true, id: "internal-admin-exposed", name: "Internal admin reachable", severity: "high", requests: 1 });
  });

  it("raw requests to the target host, the legacy `requests` key, payload lists and safe helpers", () => {
    const yaml = base(`requests:
  - raw:
      - |
        GET /debug?x={{rand_int(1,9)}}&y={{word}} HTTP/1.1
        Host: {{Hostname}}
    payloads:
      word: [one, two, three]
    matchers:
      - type: regex
        regex: ["stack trace"]
`);
    const r = validateCustomTemplate(yaml);
    expect(r.ok, JSON.stringify(r)).toBe(true);
    expect(r.ok && r.requests).toBe(3);
  });
});

describe("validateCustomTemplate: refuses every other protocol", () => {
  it.each(["code", "headless", "javascript", "network", "tcp", "dns", "file", "ssl", "whois", "websocket", "workflows", "flow", "variables", "self-contained"])("%s", (key) => {
    const out = problems(base(GOOD_HTTP, `${key}: ["x"]\n`));
    expect(out.join(" ")).toContain(`"${key}" is not available`);
  });

  it("and unknown top-level fields", () => {
    expect(problems(base(GOOD_HTTP, "totally-new: 1\n")).join(" ")).toContain("not a supported template field");
  });
});

describe("validateCustomTemplate: keeps requests on the scanned site", () => {
  it.each([
    ["an absolute path", `path: ["http://evil.example/x"]`],
    ["a protocol-relative path", `path: ["//evil.example/x"]`],
    ["a bare path with no BaseURL", `path: ["/admin"]`],
    ["another address after BaseURL", `path: ["{{BaseURL}}/r?u=http://evil.example"]`],
    ["a Hostname-less Host header", `path: ["{{BaseURL}}/"]\n    headers:\n      Host: evil.example`],
  ])("%s", (_name, req) => {
    const yaml = base(`http:\n  - ${req}\n    matchers:\n      - type: status\n        status: [200]\n`);
    expect(problems(yaml).length).toBeGreaterThan(0);
  });

  it.each([
    ["an absolute request line", "GET http://evil.example/ HTTP/1.1\n        Host: {{Hostname}}"],
    ["a different Host header", "GET / HTTP/1.1\n        Host: evil.example"],
    ["a Host header with a port swap", "GET / HTTP/1.1\n        host: {{Hostname}}.evil.example"],
    ["a malformed request line", "this is not http"],
    ["a disallowed method", "CONNECT / HTTP/1.1\n        Host: {{Hostname}}"],
  ])("raw: %s", (_name, rawReq) => {
    const yaml = base(`http:\n  - raw:\n      - |\n        ${rawReq}\n    matchers:\n      - type: status\n        status: [200]\n`);
    expect(problems(yaml).length).toBeGreaterThan(0);
  });

  it("refuses interactsh anywhere, including the callback placeholder", () => {
    const yaml = base(`http:\n  - method: GET\n    path: ["{{BaseURL}}/?u={{interactsh-url}}"]\n    matchers:\n      - type: word\n        part: interactsh_protocol\n        words: [http]\n`);
    expect(problems(yaml).join(" ")).toMatch(/interactsh|not allowed/);
  });
});

describe("validateCustomTemplate: nothing that reads files or runs code", () => {
  // The parsed document has no comments, so only the raw text shows these.
  it.each([
    ["on its own line", `${base(GOOD_HTTP)}# !include:other.yaml\n`],
    ["indented in a block", base(GOOD_HTTP.replace("    matchers:", "    # !include:/root/nuclei-templates/x.yaml\n    matchers:"))],
    ["after a value", base(GOOD_HTTP).replace("severity: HIGH", "severity: HIGH # !include:other.yaml")],
    ["with Windows line endings", `${base(GOOD_HTTP)}# !include:other.yaml\n`.replace(/\n/g, "\r\n")],
    ["inside text", base(GOOD_HTTP.replace("Admin console", "# !include:other.yaml"))],
  ])("refuses nuclei's include comment %s", (_where, yaml) => {
    expect(problems(yaml)).toEqual([expect.stringContaining("!include")]);
  });

  it("still accepts ordinary comments", () => {
    expect(problems(`# include: the admin page\n${base(GOOD_HTTP)}# see other.yaml\n`)).toEqual([]);
  });

  it.each([
    ["file helper", '{{file("/etc/passwd")}}'],
    ["exec helper", '{{exec("id")}}'],
    ["env-style variable", "{{env}}"],
    ["nested call", "{{base64(rand_int(1,2))}}"],
    ["template-path variable", "{{template-path}}"],
    ["DNS resolve helper", '{{resolve("evil.example")}}'],
  ])("%s", (_name, expr) => {
    const yaml = base(`http:\n  - method: GET\n    path: ["{{BaseURL}}/?q=${expr.replace(/"/g, "'")}"]\n    matchers:\n      - type: status\n        status: [200]\n`);
    expect(problems(yaml).join(" ")).toContain("is not allowed");
  });

  it("payload files (a string where a list belongs)", () => {
    const yaml = base(`http:\n  - method: GET\n    path: ["{{BaseURL}}/{{p}}"]\n    payloads:\n      p: /usr/share/wordlists/rockyou.txt\n    matchers:\n      - type: status\n        status: [200]\n`);
    expect(problems(yaml).join(" ")).toContain("inline list");
  });

  it("DSL matchers, which can call arbitrary helper functions", () => {
    const yaml = base(`http:\n  - method: GET\n    path: ["{{BaseURL}}/"]\n    matchers:\n      - type: dsl\n        dsl: ["contains(body, 'x')"]\n`);
    expect(problems(yaml).join(" ")).toContain('matcher type "dsl"');
  });

  it("DSL extractors", () => {
    const yaml = base(GOOD_HTTP.replace("matchers:", "extractors:\n      - type: dsl\n        dsl: ['x']\n    matchers:"));
    expect(problems(yaml).join(" ")).toContain('extractor type "dsl"');
  });
});

describe("validateCustomTemplate: no unusual traffic or volume", () => {
  it.each(["unsafe", "race", "pipeline", "fuzzing", "host-redirects", "cookie-reuse", "digest-username"])("%s is refused", (key) => {
    const yaml = base(GOOD_HTTP.replace("    matchers:", `    ${key}: true\n    matchers:`));
    expect(problems(yaml).join(" ")).toContain(`"${key}" is not allowed`);
  });

  it("caps redirects", () => {
    expect(problems(base(GOOD_HTTP.replace("    matchers:", "    redirects: true\n    max-redirects: 50\n    matchers:"))).join(" ")).toContain("max-redirects");
  });

  it("caps requests per scan, counting clusterbomb payload combinations", () => {
    const nums = (n: number) => `[${Array.from({ length: n }, (_, i) => i).join(", ")}]`;
    const yaml = base(`http:\n  - method: GET\n    path: ["{{BaseURL}}/{{a}}/{{b}}"]\n    attack: clusterbomb\n    payloads:\n      a: ${nums(10)}\n      b: ${nums(10)}\n    matchers:\n      - type: status\n        status: [200]\n`);
    expect(problems(yaml).join(" ")).toContain(`The limit is ${MAX_REQUESTS_PER_TEMPLATE}`);
  });

  it("limits the number of http blocks", () => {
    const block = `  - method: GET\n    path: ["{{BaseURL}}/"]\n    matchers:\n      - type: status\n        status: [200]\n`;
    expect(problems(base(`http:\n${block.repeat(6)}`)).join(" ")).toContain("at most");
  });

  it("requires a matcher, so every finding has evidence", () => {
    expect(problems(base(`http:\n  - method: GET\n    path: ["{{BaseURL}}/"]\n`)).join(" ")).toContain("at least one matcher");
  });
});

describe("validateCustomTemplate: the document itself", () => {
  it("rejects bad ids, missing info and severity", () => {
    expect(problems(GOOD_HTTP).length).toBeGreaterThan(0);
    expect(problems(base(GOOD_HTTP).replace("internal-admin-exposed", "../../etc/passwd")).join(" ")).toContain("id must be");
    expect(problems(base(GOOD_HTTP).replace("severity: HIGH", "severity: apocalyptic")).join(" ")).toContain("info.severity");
  });

  it("rejects empty, oversized, multi-document and non-YAML input", () => {
    expect(problems("")).toEqual(["The template is empty."]);
    expect(problems("x".repeat(MAX_TEMPLATE_BYTES + 1))[0]).toContain("larger than");
    expect(problems(base(GOOD_HTTP) + "\n---\n" + base(GOOD_HTTP))[0]).toContain("exactly one");
    expect(problems("id: [unclosed")[0]).toContain("not valid YAML");
    expect(problems("- just\n- a list")[0]).toContain("must be a YAML map");
  });

  it("survives alias bombs without hanging", () => {
    const yaml = ["a: &a [x,x,x,x,x,x,x,x,x]", ...Array.from({ length: 12 }, (_, i) => `b${i}: &b${i} [${(i === 0 ? ["*a"] : [`*b${i - 1}`]).concat(i === 0 ? ["*a"] : [`*b${i - 1}`]).join(",")}]`)].join("\n");
    const start = Date.now();
    expect(validateCustomTemplate(yaml).ok).toBe(false);
    expect(Date.now() - start).toBeLessThan(1000);
  });

  it("never throws, whatever it is given", () => {
    for (const v of [null, undefined, 5, {}, [], "\u0000", "id: !!js/function 'x'"]) expect(() => validateCustomTemplate(v as never)).not.toThrow();
  });
});

// nuclei loads none of these and says nothing, so the customer has to be told when saving.
describe("validateCustomTemplate: what nuclei itself would refuse", () => {
  const withInfo = (line: string) => base(GOOD_HTTP).replace("  severity: HIGH", `  severity: HIGH\n  ${line}`);
  const withMatcher = (m: string) => base(`http:\n  - path: ["{{BaseURL}}/"]\n    matchers:\n      - ${m}\n`);
  const withBlock = (line: string) => base(GOOD_HTTP.replace("    matchers:", `    ${line}\n    matchers:`));

  it.each(["ab--cd", "abc-", "a---"])("the id %s", (id) => {
    expect(problems(base(GOOD_HTTP).replace("internal-admin-exposed", id)).join(" ")).toContain("id must be");
  });

  it("but not an ordinary id", () => {
    for (const id of ["abc", "a-b", "cve-2026-1234", "a".repeat(64)]) expect(problems(base(GOOD_HTTP).replace("internal-admin-exposed", id))).toEqual([]);
  });

  it.each(["author: { name: me }", "author: [[me]]", "author: [me, { name: you }]"])("%s", (line) => {
    expect(problems(withInfo(line)).join(" ")).toContain("info.author must be");
  });

  it.each(["author: me", "author: me, you", "author: [me, you]", "author: 42", "author:", 'author: "  "', "author: []", "tags: a,b", "description: x", "classification: { cwe-id: CWE-22 }", "metadata: { a: 1 }"])("but not %s", (line) => {
    expect(problems(withInfo(line))).toEqual([]);
  });

  it("an info field nuclei doesn't know", () => {
    expect(problems(withInfo("autor: me")).join(" ")).toContain('info: "autor" is not a template field');
  });

  it("both http and requests", () => {
    expect(problems(base(GOOD_HTTP) + GOOD_HTTP.replace("http:", "requests:")).join(" ")).toContain("not both");
  });

  it.each([
    ["http", `http:\n  path: ["{{BaseURL}}/"]\n  matchers:\n    - { type: status, status: [200] }\n`],
    ["path", `http:\n  - path: "{{BaseURL}}/"\n    matchers:\n      - { type: status, status: [200] }\n`],
    ["matchers", `http:\n  - path: ["{{BaseURL}}/"]\n    matchers: { type: status, status: [200] }\n`],
  ])("%s that isn't a list", (field, http) => {
    expect(problems(base(http)).join(" ")).toContain(`${field} must be a list`);
  });

  it.each([
    ["{ type: word, words: Admin }", "words must be a list"],
    ["{ type: status, status: 200 }", "status must be a list"],
    ['{ type: status, status: ["200"] }', "whole numbers"],
    ["{ type: status, words: [x] }", '"words" does not belong in a status matcher'],
    ["{ type: word, words: [x], wrods: [y] }", '"wrods" does not belong in a word matcher'],
    ["{ type: regex, regex: [x], case-insensitive: true }", "(?i)"],
    ["{ type: word, words: [x], condition: AND }", 'condition must be "and" or "or"'],
    ['{ type: binary, binary: ["4g"] }', "hexadecimal"],
    ['{ type: binary, binary: ["504"] }', "hexadecimal"],
    ['{ type: regex, regex: ["(?=x)y"] }', "lookahead"],
  ])("the matcher %s", (matcher, says) => {
    expect(problems(withMatcher(matcher)).join(" ")).toContain(says);
  });

  it.each([
    "{ type: word, part: header, words: [x, 5], condition: and, case-insensitive: true, negative: true, name: n, internal: false }",
    '{ type: binary, binary: ["504B0304", 4850] }',
    "{ type: status, status: [200, 302], words: null, case-insensitive: false }",
    '{ type: regex, regex: ["(?i)admin [a-z]+"] }',
    "{ type: size, size: [10] }",
  ])("but not the matcher %s", (matcher) => {
    expect(problems(withMatcher(matcher))).toEqual([]);
  });

  it.each([
    ['{ type: regex, regex: ["a(?!b)"] }', "lookahead"],
    ["{ type: regex, regex: [a], group: -1 }", "group"],
    ["{ type: kval, kval: server }", "kval must be a list"],
    ["{ type: regex, regex: [a], case-insensitive: true }", "case-insensitive"],
    ["{ type: regex, regex: [a], gruop: 1 }", '"gruop" is not allowed in an extractor'],
  ])("the extractor %s", (extractor, says) => {
    expect(problems(withBlock(`extractors: [${extractor}]`)).join(" ")).toContain(says);
  });

  it("but not ordinary extractors", () => {
    expect(problems(withBlock('extractors: [{ type: regex, regex: ["v([0-9.]+)"], group: 1, part: body, name: v, internal: true }, { type: kval, kval: [server], case-insensitive: true }, { type: json, json: [".a"] }, { type: xpath, xpath: ["/a"], attribute: href }]'))).toEqual([]);
  });

  const payloads = (attack: string, lists: string) => base(`http:\n  - path: ["{{BaseURL}}/{{a}}/{{b}}"]\n${attack}    payloads: ${lists}\n    matchers:\n      - { type: status, status: [200] }\n`);
  it("an empty payload list, and several lists with no attack type that combines them", () => {
    expect(problems(payloads("    attack: pitchfork\n", "{ a: [], b: [1] }")).join(" ")).toContain('payload "a" is empty');
    expect(problems(payloads("", "{ a: [1], b: [1] }")).join(" ")).toContain("pitchfork or clusterbomb");
    expect(problems(payloads("    attack: batteringram\n", "{ a: [1], b: [1] }")).join(" ")).toContain("pitchfork or clusterbomb");
    expect(problems(payloads("    attack: pitchfork\n", "{ a: [1], b: [1] }"))).toEqual([]);
  });

  it("but not a second payload list the block never uses, which nuclei drops", () => {
    expect(problems(base(`http:\n  - path: ["{{BaseURL}}/{{first}}"]\n    payloads: { first: [1], unused: [1] }\n    matchers:\n      - { type: status, status: [200] }\n`))).toEqual([]);
  });
});

describe("withDefaultAuthor", () => {
  const TEMPLATE = base(GOOD_HTTP);
  const author = (yaml: string) => YAML.parse(yaml).info.author;
  const withLine = (line: string) => TEMPLATE.replace("  severity: HIGH", `${line}\n  severity: HIGH`);

  it("adds one line and leaves the rest as the customer wrote it", () => {
    expect(withDefaultAuthor(TEMPLATE)).toBe(TEMPLATE.replace("  name:", "  author: customer\n  name:"));
  });

  it.each([
    ["CRLF", TEMPLATE.replace(/\n/g, "\r\n")],
    ["deeper indentation and a comment", TEMPLATE.replace("  name:", "    # ours\n    name:").replace("  severity:", "    severity:")],
    ["info in braces", `id: abc\ninfo: { name: "N: 1", severity: low }\n${GOOD_HTTP}`],
    ["the whole template in braces", JSON.stringify(YAML.parse(TEMPLATE))],
  ])("adds one with %s, changing nothing else", (_what, yaml) => {
    const out = withDefaultAuthor(yaml);
    const { author: added, ...info } = YAML.parse(out).info;
    expect(added).toBe("customer");
    expect({ ...YAML.parse(out), info }).toEqual(YAML.parse(yaml));
    expect(validateCustomTemplate(out).ok).toBe(true);
  });

  // nuclei counts each of these as no author.
  it.each(["  author:", "  author: # me?", "  author: ~", '  author: ""', "  author: '  '", "  author: []", "  author: [~]", "  author:\n    -"])("fills in a blank one: %j", (line) => {
    const out = withDefaultAuthor(withLine(line));
    expect(author(out)).toBe("customer");
    expect(validateCustomTemplate(out).ok).toBe(true);
  });

  // nuclei runs a list holding an empty name.
  it.each(["  author: me", "  author: me, you", "  author: [me, you]", '  author: [""]', "  author: 42", "  author:\n    - me"])("leaves a real one alone: %j", (line) => {
    expect(withDefaultAuthor(withLine(line))).toBe(withLine(line));
  });
});
