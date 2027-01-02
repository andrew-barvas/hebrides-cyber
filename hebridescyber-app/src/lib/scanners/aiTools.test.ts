// @vitest-environment node
// AI tools left open to the internet. The bodies are what each tool's own source
// sends before sign-in (Jan 2027), cut down to the fields read.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const ports = vi.hoisted(() => ({ state: {} as Record<number, string[]>, other: "refused" }));
vi.mock("./ports", () => ({
  probePort: vi.fn(async (_host: string, port: number) => {
    const plan = ports.state[port];
    return plan ? (plan.length > 1 ? plan.shift() : plan[0]) : ports.other;
  }),
}));

import { buildAiToolFindings, checkAiTools, langflowIsVulnerable } from "./aiTools";

const SITE = "https://example.com";
const AT = (port: number) => `http://example.com:${port}`;
const json = (body: unknown, status = 200) => () => Response.json(body, { status });
const html = (body: string) => () => new Response(body, { headers: { "content-type": "text/html" } });
const WEBUI = (extra = {}, features = {}) => json({ status: true, name: "Acme chat", version: "0.6.5", features: { auth: true, enable_signup: false, ...features }, ...extra });
const N8N = (showSetupOnFirstLoad: boolean) => json({ data: { versionCli: "1.90.0", userManagement: { authenticationMethod: "email", showSetupOnFirstLoad } } });
const LANGFLOW = (version: string) => json({ version, main_version: version, package: "Langflow" });

let asked: string[];
/** Answers these addresses; everything else is a plain 404. */
function serve(pages: Record<string, () => Response | Promise<Response>>) {
  asked = [];
  vi.stubGlobal("fetch", vi.fn(async (input: string | URL, init?: { method?: string }) => {
    asked.push(`${init?.method ?? "GET"} ${String(input)}`);
    return pages[String(input)]?.() ?? new Response("", { status: 404 });
  }));
}
const scan = async () => {
  const result = await checkAiTools(SITE);
  return { result, findings: buildAiToolFindings(result).map((f) => `${f.severity} ${f.checkId}`) };
};

beforeEach(() => {
  ports.state = {};
  ports.other = "refused";
});
afterEach(() => vi.unstubAllGlobals());

describe("what is reported", () => {
  it.each([
    ["Ollama on its own port", 11434, { "/": html("Ollama is running"), "/api/tags": json({ models: [{ name: "a" }, { name: "b" }] }), "/api/version": json({ version: "0.5.1" }) }, ["high ai-tools.no-sign-in:ollama:11434"]],
    ["Open WebUI with sign-in off", 3000, { "/api/config": WEBUI({}, { auth: false }) }, ["high ai-tools.no-sign-in:open-webui:3000"]],
    ["Open WebUI with no first user", 8080, { "/api/config": WEBUI({ onboarding: true }, { enable_signup: true }) }, ["critical ai-tools.unclaimed:open-webui:8080"]],
    ["Open WebUI anyone can join", 3000, { "/api/config": WEBUI({}, { enable_signup: true }) }, ["low ai-tools.open-sign-up:open-webui:3000"]],
    ["Open WebUI that asks for a sign-in", 3000, { "/api/config": WEBUI() }, ["info ai-tools.reachable:open-webui:3000"]],
    ["n8n nobody has claimed", 5678, { "/rest/settings": N8N(true) }, ["critical ai-tools.unclaimed:n8n:5678"]],
    ["n8n with an owner", 5678, { "/rest/settings": N8N(false) }, ["info ai-tools.reachable:n8n:5678"]],
    ["Flowise with no sign-in", 3000, { "/": html("<title>Flowise - Build AI Agents</title>"), "/api/v1/chatflows": json([{ flowData: "private" }]) }, ["high ai-tools.no-sign-in:flowise:3000"]],
    ["Flowise that asks for a sign-in", 3000, { "/": html("<title>Flowise</title>"), "/api/v1/chatflows": json({ error: "Unauthorized" }, 401) }, ["info ai-tools.reachable:flowise:3000"]],
    ["an old Langflow", 7860, { "/api/v1/version": LANGFLOW("1.2.0") }, ["critical ai-tools.known-flaw:langflow:7860"]],
    ["a fixed Langflow", 7860, { "/api/v1/version": LANGFLOW("1.3.0") }, ["medium ai-tools.reachable:langflow:7860"]],
  ] as const)("%s", async (_name, port, pages, expected) => {
    ports.state[port] = ["open"];
    serve(Object.fromEntries(Object.entries(pages).map(([path, page]) => [AT(port) + path, page])));
    expect((await scan()).findings).toEqual(expected);
  });

  it("finds a tool served as the site itself", async () => {
    serve({ [`${SITE}/rest/settings`]: N8N(true) });
    expect((await scan()).findings).toEqual(["critical ai-tools.unclaimed:n8n:443"]);
  });

  it("gives the version and the flaw's number, and every finding says how to fix it", async () => {
    ports.state[7860] = ["open"];
    serve({ [`${AT(7860)}/api/v1/version`]: LANGFLOW("1.0.19") });
    const [f] = buildAiToolFindings((await scan()).result);
    expect(f).toMatchObject({ cveIds: ["CVE-2025-3248"], title: expect.stringContaining("1.0.19"), remediation: expect.stringContaining("Close port 7860") });
  });

  it("calls a Langflow vulnerable only when its version can be read and is older", () => {
    expect(["1.2.9", "0.6.1", "1.3.0", "1.10.0", "nightly", null].map(langflowIsVulnerable)).toEqual([true, true, false, false, false, false]);
  });
});

describe("what isn't a tool", () => {
  it("a site that answers everything with a page or with JSON", async () => {
    ports.state = Object.fromEntries([3000, 5678, 7860, 8080, 11434].map((p) => [p, ["open"]]));
    for (const answer of [html("<title>Acme</title>"), json({ status: true, data: {}, version: "1.0" }), json([])]) {
      vi.stubGlobal("fetch", vi.fn(async () => answer()));
      expect(await scan()).toEqual({ result: { status: "checked", tools: [] }, findings: [] });
    }
  });

  it("an Ollama behind a sign-in isn't called open", async () => {
    ports.state[11434] = ["open"];
    serve({ [`${AT(11434)}/`]: html("Ollama is running"), [`${AT(11434)}/api/tags`]: () => new Response("", { status: 401 }) });
    expect((await scan()).findings).toEqual(["info ai-tools.reachable:ollama:11434"]);
  });
});

describe("staying read-only", () => {
  it("sends only GETs, and never asks Langflow to sign us in", async () => {
    ports.state = Object.fromEntries([3000, 5678, 7860, 8080, 11434].map((p) => [p, ["open"]]));
    serve({ [`${AT(7860)}/api/v1/version`]: LANGFLOW("1.5.0") });
    await scan();
    expect(asked.filter((a) => !a.startsWith("GET "))).toEqual([]);
    expect(asked.filter((a) => /login|signup|signin/i.test(a))).toEqual([]);
  });

  it("doesn't read Flowise's list of flows", async () => {
    ports.state[3000] = ["open"];
    const flows = Response.json([{ flowData: "private" }]);
    const read = vi.spyOn(flows, "text");
    serve({ [`${AT(3000)}/`]: html("<title>Flowise</title>"), [`${AT(3000)}/api/v1/chatflows`]: () => flows });
    const { result } = await scan();
    expect(read).not.toHaveBeenCalled();
    expect(JSON.stringify(result)).not.toContain("private");
  });
});

describe("no answer isn't clean", () => {
  it("a tool's port that fails, or stops answering, stays undecided", async () => {
    ports.state = { 5678: ["failed"], 7860: ["open"] };
    serve({ [`${AT(7860)}/api/v1/version`]: () => Promise.reject(new TypeError("fetch failed")) });
    const { result } = await scan();
    expect(result).toMatchObject({ status: "checked", incompleteChecks: expect.arrayContaining(["ai-tools.unclaimed:n8n:5678", "ai-tools.known-flaw:langflow:7860"]) });
  });

  it("asks a silent port twice, then takes it as firewalled when the site is up", async () => {
    ports.state[11434] = ["silent", "open"];
    serve({ [`${AT(11434)}/`]: html("Ollama is running"), [`${AT(11434)}/api/tags`]: json({ models: [] }) });
    expect((await scan()).findings).toEqual(["high ai-tools.no-sign-in:ollama:11434"]);
    ports.state[11434] = ["silent"];
    expect((await scan()).result).toEqual({ status: "checked", tools: [] });
  });

  it("is an error when nothing answers at all", async () => {
    ports.other = "silent";
    vi.stubGlobal("fetch", vi.fn(async () => Promise.reject(new TypeError("fetch failed"))));
    expect((await scan()).result.status).toBe("error");
    expect((await checkAiTools("not a url")).status).toBe("error");
  });
});
