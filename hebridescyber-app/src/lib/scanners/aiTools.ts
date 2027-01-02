// AI tools left open to the internet: Ollama, Open WebUI, Flowise, Langflow and
// n8n. They are often started for a trial, listen on every address, and run
// whatever they are asked to, so one without a sign-in is a way into the server.
//
// Looks on the site's own address and on the ports these tools use by default.
//
// Evidence and safety (docs/SCANNER-CONVENTIONS.md):
// - Ordinary GETs of what each tool tells anyone before sign-in, checked against
//   its published source. Nothing is signed in to, created, run or changed.
// - A tool is named only from its own answer (its JSON fields or page title),
//   never from an open port or a 200, so a site that answers everything isn't one.
// - We never read what is stored in it. For Flowise only the status and type of
//   the answer are looked at; for Ollama only how many models there are.
// - Langflow is never asked whether it signs visitors in by itself: that request
//   would sign us in and create a token. The finding says we can't tell.
// - A request with no answer goes in `incompleteChecks`, never counts as clean.
import { compareVersions } from "../cveIndex";
import type { Finding } from "./index";
import { isNoAnswer } from "./httpProbe";
import { probePort } from "./ports";
import * as FIX from "./remediationText";

export type AiToolId = "ollama" | "open-webui" | "flowise" | "langflow" | "n8n";
export type AiTool = {
  tool: AiToolId;
  port: number;
  url: string;
  version: string | null;
  /**
   * "open": it can be used with no sign-in. "unclaimed": nobody has made the
   * first account, so the next visitor can, and owns it. "sign-in": it asks.
   * "unknown": it is there, and whether it asks can't be seen without trying.
   */
  access: "open" | "unclaimed" | "sign-in" | "unknown";
  /** Anyone can make an account (Open WebUI). */
  signUp?: boolean;
  /** How many models it offers (Ollama). */
  models?: number;
};
export type AiToolsResult =
  | { status: "checked"; tools: AiTool[]; /** checkIds whose request got no answer (findingLifecycle.ts). */ incompleteChecks?: string[] }
  | { status: "error"; note: string };

export const AI_TOOL_NAMES: Record<AiToolId, string> = { ollama: "Ollama", "open-webui": "Open WebUI", flowise: "Flowise", langflow: "Langflow", n8n: "n8n" };
const ALL = Object.keys(AI_TOOL_NAMES) as AiToolId[];
/** Where each listens unless told otherwise. */
export const AI_TOOL_PORTS: Record<number, AiToolId[]> = { 3000: ["open-webui", "flowise"], 5678: ["n8n"], 7860: ["langflow"], 8080: ["open-webui"], 11434: ["ollama"] };
const KINDS = ["no-sign-in", "unclaimed", "open-sign-up", "known-flaw", "reachable"] as const;
/** CVE-2025-3248: code run with no sign-in. On CISA's list of flaws being used. */
const LANGFLOW_FIXED = "1.3.0";
const TIMEOUT_MS = 6_000;
const MAX_CHARS = 200_000;

type Json = Record<string, unknown>;
const object = (v: unknown): Json | null => (v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : null);
const text = (v: unknown) => (typeof v === "string" && /^[\w.+-]{1,40}$/.test(v) ? v : null);

type Seen = Omit<AiTool, "tool" | "port" | "url">;

/** Open WebUI's `/api/config`. Its name can be changed, so the fields are what identify it. */
export function readOpenWebUi(body: unknown): Seen | null {
  const c = object(body);
  const features = object(c?.features);
  if (!c || c.status !== true || typeof c.version !== "string" || typeof features?.auth !== "boolean" || typeof features.enable_signup !== "boolean") return null;
  const access = !features.auth ? "open" : c.onboarding === true ? "unclaimed" : "sign-in";
  return { version: text(c.version), access, ...(access === "sign-in" && features.enable_signup ? { signUp: true } : {}) };
}

/** n8n's `/rest/settings`, which its own sign-in page reads. */
export function readN8n(body: unknown): Seen | null {
  const data = object(object(body)?.data);
  const users = object(data?.userManagement);
  if (!data || typeof users?.authenticationMethod !== "string") return null;
  return { version: text(data.versionCli), access: users.showSetupOnFirstLoad === true ? "unclaimed" : "sign-in" };
}

/** Langflow's `/api/v1/version`. */
export function readLangflow(body: unknown): Seen | null {
  const v = object(body);
  return v && typeof v.package === "string" && /^Langflow\b/.test(v.package) && typeof v.version === "string" ? { version: text(v.version), access: "unknown" } : null;
}

/** True when this Langflow is older than the fix. A version we can't read is never called vulnerable. */
export function langflowIsVulnerable(version: string | null): boolean {
  return version !== null && compareVersions(version, LANGFLOW_FIXED) === "lt";
}

/** No answer: null. Otherwise the status, what kind of answer it was, and its text when asked for. */
type Reply = { status: number; json: boolean; body: string } | null;
async function get(url: string, read = true): Promise<Reply> {
  try {
    const res = await fetch(url, { redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS) });
    if (isNoAnswer(res.status)) {
      await res.body?.cancel();
      return null;
    }
    const json = /\bjson\b/i.test(res.headers.get("content-type") ?? "");
    const wanted = read && res.status === 200;
    const body = wanted ? (await res.text()).slice(0, MAX_CHARS) : "";
    if (!wanted) await res.body?.cancel();
    return { status: res.status, json, body };
  } catch {
    return null;
  }
}
function parse(r: Reply): unknown {
  try {
    return r?.status === 200 ? JSON.parse(r.body) : null;
  } catch {
    return null;
  }
}

/** What one tool says at `base`: the tool, "absent", or "no-answer". */
async function look(tool: AiToolId, base: string, root: () => Promise<Reply>): Promise<Seen | "absent" | "no-answer"> {
  const from = async (path: string, reader: (body: unknown) => Seen | null) => {
    const r = await get(`${base}${path}`);
    return r === null ? "no-answer" : (reader(parse(r)) ?? "absent");
  };
  if (tool === "open-webui") return from("/api/config", readOpenWebUi);
  if (tool === "n8n") return from("/rest/settings", readN8n);
  if (tool === "langflow") return from("/api/v1/version", readLangflow);

  const front = await root();
  if (front === null) return "no-answer";
  if (tool === "ollama") {
    if (front.body.trim() !== "Ollama is running") return "absent";
    const [list, version] = await Promise.all([get(`${base}/api/tags`), get(`${base}/api/version`)]);
    if (list === null) return "no-answer";
    const models = object(parse(list))?.models;
    return { version: text(object(parse(version))?.version), ...(Array.isArray(models) ? { access: "open", models: models.length } : { access: "sign-in" }) };
  }
  if (!/<title>\s*Flowise\b/i.test(front.body)) return "absent";
  // Its list of flows, without reading it: an answer in JSON means no sign-in is asked for.
  const flows = await get(`${base}/api/v1/chatflows`, false);
  return flows === null ? "no-answer" : { version: null, access: flows.status === 200 && flows.json ? "open" : "sign-in" };
}

/** `siteOnly` leaves the other ports alone, for the benchmark: its sites share one machine. */
export async function checkAiTools(targetUrl: string, { siteOnly = false }: { siteOnly?: boolean } = {}): Promise<AiToolsResult> {
  let site: URL;
  try {
    site = new URL(targetUrl);
  } catch {
    return { status: "error", note: "The target is not a valid web address." };
  }
  const sitePort = Number(site.port || (site.protocol === "https:" ? 443 : 80));
  const found: AiTool[] = [];
  const unread = new Set<string>();
  const unanswered = (tools: AiToolId[], port: number) => tools.forEach((t) => KINDS.forEach((k) => unread.add(`ai-tools.${k}:${t}:${port}`)));
  /** True once anything at this place answered. */
  const visit = async (base: string, port: number, tools: AiToolId[]): Promise<boolean> => {
    let front: Promise<Reply> | undefined;
    const root = () => (front ??= get(`${base}/`));
    const seen = await Promise.all(tools.map((t) => look(t, base, root)));
    seen.forEach((s, i) => {
      if (s === "no-answer") unanswered([tools[i]], port);
      else if (s !== "absent") found.push({ tool: tools[i], port, url: base, ...s });
    });
    return seen.some((s) => s !== "no-answer");
  };

  const ports = Object.keys(AI_TOOL_PORTS).map(Number).filter((p) => !siteOnly && p !== sitePort);
  const [siteAnswered, first] = await Promise.all([visit(site.origin, sitePort, ALL), Promise.all(ports.map((p) => probePort(site.hostname, p)))]);
  // As in ports.ts: silence means a firewall only when the host answers somewhere else.
  const alive = siteAnswered || first.some((r) => r === "open" || r === "refused");
  if (!alive) return { status: "error", note: "The site didn't answer, so AI tools weren't looked for." };
  await Promise.all(
    ports.map(async (port, i) => {
      const state = first[i] === "silent" ? await probePort(site.hostname, port) : first[i];
      if (state === "open") await visit(`http://${site.hostname}:${port}`, port, AI_TOOL_PORTS[port]);
      else if (state === "failed") unanswered(AI_TOOL_PORTS[port], port);
    })
  );
  found.sort((a, b) => a.port - b.port || a.tool.localeCompare(b.tool));
  return { status: "checked", tools: found, ...(unread.size ? { incompleteChecks: [...unread] } : {}) };
}

/** Pure: what to report about the tools found. */
export function buildAiToolFindings(result: AiToolsResult | undefined): Finding[] {
  if (result?.status !== "checked") return [];
  return result.tools.flatMap((t): Finding[] => {
    const name = AI_TOOL_NAMES[t.tool];
    const key = `${t.tool}:${t.port}`;
    const remediation = FIX.aiToolRemediation(t.tool, t.port);
    const version = t.version ? ` It says it is version ${t.version}.` : "";
    const out: Finding[] = [];
    if (t.tool === "langflow" && langflowIsVulnerable(t.version)) {
      out.push({
        checkId: `ai-tools.known-flaw:${key}`,
        severity: "critical",
        title: `${name} ${t.version} lets anyone run code on this server`,
        detail: `${t.url} says it is ${name} ${t.version}. Versions before ${LANGFLOW_FIXED} have CVE-2025-3248, which runs a stranger's code without a sign-in, and CISA lists it as used in attacks. We read the version only and didn't try the flaw.`,
        cveIds: ["CVE-2025-3248"],
        remediation,
      });
    }
    if (t.access === "open") {
      const proof = {
        ollama: `It listed its models (${t.models ?? 0}) to us without a sign-in. Anyone can run them at your cost, and add or delete them.`,
        "open-webui": "Its settings say sign-in is switched off, so every visitor can use it and change it.",
        flowise: "It answered a request for its list of flows without a sign-in. We didn't read the list. Flows often hold passwords and keys for other systems.",
        langflow: "",
        n8n: "",
      }[t.tool];
      out.push({ checkId: `ai-tools.no-sign-in:${key}`, severity: "high", title: `${name} can be used without signing in (port ${t.port})`, detail: `${t.url} is ${name}, open to the internet. ${proof}${version}`, remediation });
    } else if (t.access === "unclaimed") {
      out.push({
        checkId: `ai-tools.unclaimed:${key}`,
        severity: "critical",
        title: `${name} is waiting for its first user, and anyone can be it (port ${t.port})`,
        detail: `${t.url} is ${name} with no account set up yet. Whoever opens it next can make the first account and controls it, including what it runs on this server.${version} We only read its settings.`,
        remediation,
      });
    } else if (t.signUp) {
      out.push({
        checkId: `ai-tools.open-sign-up:${key}`,
        severity: "low",
        title: `Anyone can make an account on ${name} (port ${t.port})`,
        detail: `${t.url} is ${name}, and its settings say new accounts are allowed. A new account may still need approval, which can't be seen from outside.${version}`,
        remediation,
      });
    } else if (!out.length) {
      const unsure = t.access === "unknown";
      out.push({
        checkId: `ai-tools.reachable:${key}`,
        severity: unsure ? "medium" : "info",
        title: `${name} can be reached from the internet (port ${t.port})`,
        detail: `${t.url} is ${name}.${version} ${unsure ? "It can be set to sign every visitor in by itself. We can't tell without signing in, so check that." : "It asks for a sign-in. Check it is meant to be public."}`,
        remediation,
      });
    }
    return out;
  });
}
