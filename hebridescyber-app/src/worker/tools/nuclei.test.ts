import { describe, it, expect } from "vitest";
import { NUCLEI_REQUESTS_PER_SECOND, NUCLEI_TIMEOUT_MS, buildInteractshArgs, buildNucleiArgs, buildTagArgument, nucleiTarget, parseNucleiOutput } from "./nuclei";

describe("buildTagArgument", () => {
  it("scopes nuclei to the newer CMS platforms by their real template tags", () => {
    const tags = buildTagArgument(["PrestaShop", "OpenCart", "TYPO3", "Umbraco", "Craft CMS", "Moodle"]).split(",");
    expect(tags).toEqual(expect.arrayContaining(["prestashop", "opencart", "typo3", "umbraco", "craftcms", "moodle"]));
  });

  it("always includes the baseline tags, incl. ssrf/oast out-of-band testing", () => {
    const tags = buildTagArgument([]).split(",");
    expect(tags).toEqual(expect.arrayContaining(["cve", "exposure", "misconfig", "default-login", "takeover", "ssrf", "oast"]));
  });

  it("adds tags mapped from detected technologies", () => {
    const tags = buildTagArgument(["WordPress", "Nginx"]).split(",");
    expect(tags).toContain("wordpress");
    expect(tags).toContain("wp-plugin");
    expect(tags).toContain("nginx");
  });

  it("contributes nothing for a technology outside the map, without erroring", () => {
    const tags = buildTagArgument(["SomeUnmappedFramework"]).split(",");
    expect(tags).toEqual(expect.arrayContaining(["cve", "exposure", "misconfig", "default-login", "takeover", "ssrf", "oast"]));
    expect(tags).not.toContain("SomeUnmappedFramework");
  });

  it("deduplicates tags reachable via more than one technology", () => {
    const tags = buildTagArgument(["ASP.NET"]).split(",");
    expect(tags.filter((t) => t === "dotnet")).toHaveLength(1);
  });
});

describe("parseNucleiOutput", () => {
  it("parses an SSRF/OAST finding the same as any other nuclei finding", () => {
    // Real shape nuclei writes when an interactsh-confirmed template
    // matches — the JSON carries no special marker for an OOB-confirmed
    // finding; nuclei itself already verified the callback before ever
    // including the entry here.
    const raw = JSON.stringify([
      {
        "template-id": "zzzcms-ssrf",
        info: { name: "ZzzCMS 1.75 - Server-Side Request Forgery", severity: "high", classification: { "cve-id": null } },
        "matched-at": "https://example.com/plugins/ueditor/php/controller.php",
        description: "ZzzCMS is vulnerable to SSRF.",
      },
    ]);
    const findings = parseNucleiOutput(raw, "https://example.com");
    expect(findings).toEqual([
      {
        severity: "high",
        title: "ZzzCMS 1.75 - Server-Side Request Forgery",
        detail: "ZzzCMS is vulnerable to SSRF. Matched at: https://example.com/plugins/ueditor/php/controller.php",
        templateId: "zzzcms-ssrf",
        matchedAt: ["https://example.com/plugins/ueditor/php/controller.php"],
      },
    ]);
  });

  // generic-env tries over 20 paths, so without the address the customer is
  // told an env file is public but not which one.
  it("says where the template matched, even when the template has a description", () => {
    const [finding] = parseNucleiOutput(
      JSON.stringify([{ "template-id": "generic-env", info: { name: "Generic Env File Disclosure", severity: "high", description: "An env file was found." }, "matched-at": "https://example.com/.env.bak" }]),
      "https://example.com",
    );
    expect(finding.detail).toBe("An env file was found. Matched at: https://example.com/.env.bak");
    expect(finding.matchedAt).toEqual(["https://example.com/.env.bak"]);
  });

  // nuclei writes one result per matcher and per path. They share a checkId, so
  // left separate the report repeats itself and the score charges each one.
  it("folds several results of one template into one finding that lists them all", () => {
    const entry = (matcher: string) => ({
      "template-id": "http-missing-security-headers",
      "matcher-name": matcher,
      info: { name: "HTTP Missing Security Headers", severity: "info", description: "Headers are missing." },
      "matched-at": "https://example.com",
    });
    const findings = parseNucleiOutput(JSON.stringify([entry("x-frame-options"), entry("referrer-policy"), entry("x-frame-options")]), "https://example.com");
    expect(findings).toHaveLength(1);
    expect(findings[0].matchers).toEqual(["x-frame-options", "referrer-policy"]);
    expect(findings[0].matchedAt).toEqual(["https://example.com/"]);
    expect(findings[0].detail).toBe("Headers are missing. Matched on: x-frame-options, referrer-policy. Matched at: https://example.com/");
  });

  it("keeps the highest severity and every CVE when results are folded", () => {
    const entry = (severity: string, cve: string, path: string) => ({ "template-id": "t", info: { name: "T", severity, classification: { "cve-id": [cve] } }, "matched-at": `https://example.com/${path}` });
    const [finding, ...rest] = parseNucleiOutput(JSON.stringify([entry("low", "cve-2024-1111", "a"), entry("critical", "CVE-2024-2222", "b"), entry("unknown", "CVE-2024-1111", "c")]), "https://example.com");
    expect(rest).toEqual([]);
    expect(finding).toMatchObject({ severity: "critical", cveIds: ["CVE-2024-1111", "CVE-2024-2222"] });
    expect(finding.matchedAt).toHaveLength(3);
  });

  it("keeps different templates apart, and results that name no template", () => {
    const findings = parseNucleiOutput(JSON.stringify([{ "template-id": "a", info: { name: "A" } }, { "template-id": "b", info: { name: "B" } }, { info: { name: "C" } }, { info: { name: "D" } }]), "https://example.com");
    expect(findings.map((f) => f.title)).toEqual(["A", "B", "C", "D"]);
  });

  it("shortens a long list of addresses instead of printing all of them", () => {
    const entries = Array.from({ length: 14 }, (_, i) => ({ "template-id": "t", info: { name: "T" }, "matched-at": `https://example.com/p${i}` }));
    const [finding] = parseNucleiOutput(JSON.stringify(entries), "https://example.com");
    expect(finding.matchedAt).toHaveLength(10);
    expect(finding.detail).toMatch(/p9 and 4 more$/);
  });

  // The report is stored and shared: a query string can carry a test payload,
  // and extracted-results can carry the very secret the template found.
  it("never repeats query strings, sign-in details or extracted values", () => {
    const [finding] = parseNucleiOutput(
      JSON.stringify([{ "template-id": "t", info: { name: "T" }, "matched-at": "https://user:hunter2@example.com/a?token=abc123#frag", "extracted-results": ["AKIAEXAMPLESECRET"] }]),
      "https://example.com",
    );
    expect(finding.matchedAt).toEqual(["https://example.com/a"]);
    expect(JSON.stringify(finding)).not.toMatch(/hunter2|abc123|AKIA|user:/);
  });

  it("accepts the host and port that TLS and network templates report", () => {
    const [finding] = parseNucleiOutput(JSON.stringify([{ "template-id": "deprecated-tls", info: { name: "Deprecated TLS" }, "matched-at": "example.com:443" }]), "https://example.com");
    expect(finding.matchedAt).toEqual(["example.com:443"]);
  });
});

// Measured with nuclei 3.11.1: templates that write {{BaseURL}}{{paths}} asked a
// target ending in "/" for "//.env", so an exposed /.env went unreported.
describe("nucleiTarget", () => {
  it.each([
    ["https://t.example/", "https://t.example"],
    ["https://t.example", "https://t.example"],
    ["http://127.0.0.1:8099/", "http://127.0.0.1:8099"],
    // A folder's own slash stays: without it many servers answer with a redirect.
    ["https://t.example/shop/", "https://t.example/shop/"],
    ["https://t.example/?a=/", "https://t.example/?a=/"],
    ["not a url/", "not a url/"],
  ])("%s becomes %s", (from, to) => {
    expect(nucleiTarget(from)).toBe(to);
  });

  it("is what nuclei is given", () => {
    const args = buildNucleiArgs("https://t.example/", "cve", "/tmp/o.json", {});
    expect(args[args.indexOf("-target") + 1]).toBe("https://t.example");
  });
});

describe("buildInteractshArgs", () => {
  it("adds nothing by default, so nuclei keeps its public collaborator pool", () => {
    expect(buildInteractshArgs({})).toEqual([]);
  });

  it("points nuclei at a self-hosted server, with an optional token", () => {
    expect(buildInteractshArgs({ INTERACTSH_SERVER: "oast.example.co.uk" })).toEqual(["-iserver", "oast.example.co.uk"]);
    expect(buildInteractshArgs({ INTERACTSH_SERVER: "oast.example.co.uk", INTERACTSH_TOKEN: " s3cret " })).toEqual(["-iserver", "oast.example.co.uk", "-itoken", "s3cret"]);
  });

  it("accepts a URL form and a port, normalised to a host", () => {
    expect(buildInteractshArgs({ INTERACTSH_SERVER: "https://oast.example.co.uk/" })).toEqual(["-iserver", "oast.example.co.uk"]);
    expect(buildInteractshArgs({ INTERACTSH_SERVER: "oast.example.co.uk:8443" })).toEqual(["-iserver", "oast.example.co.uk:8443"]);
  });

  it.each(["", "   ", "localhost", "oast.example.com; rm -rf /", "-ni", "a b.com", "oast.example.com/path", "http://", "x".repeat(300) + ".com"])(
    "ignores an invalid server %j rather than passing it to the tool",
    (server) => {
      expect(buildInteractshArgs({ INTERACTSH_SERVER: server, INTERACTSH_TOKEN: "t" })).toEqual([]);
    },
  );

  it("DISABLE_OAST=1 turns out-of-band off and wins over a server", () => {
    expect(buildInteractshArgs({ DISABLE_OAST: "1" })).toEqual(["-ni"]);
    expect(buildInteractshArgs({ DISABLE_OAST: "1", INTERACTSH_SERVER: "oast.example.co.uk" })).toEqual(["-ni"]);
  });
});

describe("buildNucleiArgs", () => {
  // Without -duc nuclei checks for newer templates as it starts and replaces
  // the pinned, SHA-256-checked set with whatever is newest.
  it("always keeps nuclei from updating itself or its pinned templates", () => {
    for (const options of [{}, { nonIntrusive: true }]) expect(buildNucleiArgs("https://t.example", "cve", "/tmp/o.json", {}, options)).toContain("-duc");
  });

  // nuclei's own default is 150 a second, and it reached 258 against one site.
  it("caps the speed, and allows long enough to finish at that speed", () => {
    const args = buildNucleiArgs("https://t.example", "cve", "/tmp/o.json", {}, { nonIntrusive: true });
    const perSecond = Number(args[args.indexOf("-rl") + 1]);
    expect(perSecond).toBe(NUCLEI_REQUESTS_PER_SECOND);
    expect(perSecond).toBeLessThanOrEqual(50);
    // 7,448 requests: the measured run for a site with WordPress, PHP and Apache.
    expect(NUCLEI_TIMEOUT_MS / 1000).toBeGreaterThan((7_448 / perSecond) * 2);
  });

  it("keeps the existing arguments and appends the out-of-band ones", () => {
    expect(buildNucleiArgs("https://t.example", "cve,ssrf", "/tmp/o.json", {})).toEqual([
      "-target", "https://t.example", "-tags", "cve,ssrf", "-json-export", "/tmp/o.json", "-silent", "-duc", "-rl", "50", "-timeout", "10",
    ]);
    expect(buildNucleiArgs("https://t.example", "cve", "/tmp/o.json", { INTERACTSH_SERVER: "oast.example.co.uk" }).slice(-2)).toEqual(["-iserver", "oast.example.co.uk"]);
  });
});

describe("non-intrusive mode (exposure profile)", () => {
  const PAYLOAD_TAGS = ["default-login", "ssrf", "oast", "sqli", "xss", "rce", "lfi", "fuzz", "dos", "intrusive", "bruteforce", "redirect", "crlf", "smuggling", "cmdi", "oob"];

  it("drops every payload-sending tag from the baseline, keeping technology tags", () => {
    const tags = buildTagArgument(["WordPress"], { nonIntrusive: true }).split(",");
    expect(tags).toEqual(expect.arrayContaining(["exposure", "misconfig", "takeover", "cve", "wordpress"]));
    for (const t of PAYLOAD_TAGS) expect(tags, t).not.toContain(t);
  });

  it("excludes payload-sending templates and turns out-of-band interaction off, whatever the env says", () => {
    const args = buildNucleiArgs("https://t.example", "exposure", "/tmp/o.json", { INTERACTSH_SERVER: "oast.example.co.uk" }, { nonIntrusive: true });
    const etags = args[args.indexOf("-etags") + 1].split(",");
    for (const t of PAYLOAD_TAGS) expect(etags, t).toContain(t);
    expect(args).toContain("-ni");
    expect(args).not.toContain("-iserver");
  });

  it("leaves the default mode unchanged", () => {
    expect(buildTagArgument([])).toContain("default-login");
    expect(buildNucleiArgs("https://t.example", "cve", "/tmp/o.json", {})).not.toContain("-etags");
  });
});
