// E-33: API-spec-aware security testing — parses a customer-supplied
// OpenAPI 2.x/3.x spec and generates targeted security checks against each
// declared endpoint. Finds what a crawler can't: undiscovered endpoints,
// missing auth requirements, excess data exposure.
//
// Split into two tiers matching the scanner pipeline's architecture:
//   - checkApiSpecPassive() runs in the base suite (index.ts's runAllChecks),
//     so on every scan of every site, and finds a published spec by itself.
//     It sends GET, HEAD and OPTIONS only. It must never send POST, PUT,
//     PATCH or DELETE: on an API with a missing check, that request works.
//   - checkApiSpecInjection() runs in the extended suite (scanExecution.ts's
//     runExtendedTools), and only against a spec the customer uploaded: SQL
//     injection and XSS probes, and requests with an empty body.
//
// Both name what they couldn't test (`incompleteChecks`), so its findings stay
// open. The first also lists each endpoint (`coverage`): checked, failed or
// skipped, with the reason. An endpoint that wasn't looked at is never "fine".
//
// If no stored spec exists, checkApiSpecPassive attempts auto-discovery at
// well-known paths (/openapi.json, /swagger.json, etc). If that also fails
// it returns status: "not_configured" with no findings.
import type { SupabaseClient } from "@supabase/supabase-js";
import type { Finding } from "./index";
import { haltableFetch } from "../toolHalt";
import {
  API_SPEC_AUTH_BYPASS,
  API_SPEC_METHOD_CONFUSION,
  API_SPEC_SCHEMA_VIOLATION,
  API_SPEC_EXCESSIVE_DATA,
  API_SPEC_SQLI,
  API_SPEC_XSS,
} from "./remediationText";

export const REQUEST_TIMEOUT_MS = 10_000;

/** Cap probes per check to keep scan time bounded. */
export const MAX_ENDPOINTS_PER_CHECK = 20;

/** Endpoints listed in the stored result; endpointsTotal has the real number. */
export const MAX_COVERAGE_ROWS = 200;

// ---- Types ---------------------------------------------------------------

export type ApiEndpoint = {
  method: string;
  path: string;
  operationId?: string;
  requiresAuth: boolean;
  parameters: Array<{ name: string; in: string; required: boolean; type?: string }>;
  requestBodyRequired?: boolean;
  requestBodyProperties?: string[];
  responseProperties?: string[];
};

export type OpenApiSpec = {
  openapi?: string;
  swagger?: string;
  paths?: Record<string, Record<string, {
    operationId?: string;
    security?: Array<Record<string, string[]>>;
    parameters?: Array<{ name: string; in: string; required?: boolean; schema?: { type?: string } }>;
    requestBody?: {
      required?: boolean;
      content?: Record<string, {
        schema?: {
          required?: string[];
          properties?: Record<string, unknown>;
        };
      }>;
    };
    responses?: Record<string, {
      content?: Record<string, {
        schema?: {
          properties?: Record<string, unknown>;
        };
      }>;
    }>;
  }>>;
  security?: Array<Record<string, string[]>>;
};

export type EndpointCoverage = { method: string; path: string; state: "checked" | "failed" | "skipped"; reason?: string };

export type ApiSpecResult =
  | {
      status: "completed";
      findings: Finding[];
      /** Endpoints whose state is "checked". */
      endpointsTested: number;
      specSource: "stored" | "auto-discovered" | "none";
      /** The first MAX_COVERAGE_ROWS endpoints. Absent on scans from before it existed. */
      coverage?: EndpointCoverage[];
      endpointsTotal?: number;
      /** checkIds this run couldn't evaluate, so their findings aren't closed (findingLifecycle.ts). */
      incompleteChecks?: string[];
    }
  | { status: "not_configured"; findings: Finding[]; endpointsTested: 0; specSource: "none" }
  | { status: "error"; note: string; findings: Finding[]; endpointsTested: 0; specSource: "none" };

// ---- Spec parsing --------------------------------------------------------

export function parseOpenApiSpec(raw: unknown): ApiEndpoint[] {
  const spec = raw as OpenApiSpec;
  if (!spec?.paths) return [];

  const globalSecurity = (spec.security ?? []).length > 0;
  const endpoints: ApiEndpoint[] = [];

  for (const [path, methods] of Object.entries(spec.paths)) {
    for (const [method, op] of Object.entries(methods)) {
      if (["get", "post", "put", "patch", "delete", "head", "options"].indexOf(method.toLowerCase()) < 0) continue;
      const opSecurity = op.security !== undefined ? op.security.length > 0 : globalSecurity;

      // Extract request body properties (OpenAPI 3.x)
      let requestBodyRequired = false;
      let requestBodyProperties: string[] = [];
      if (op.requestBody) {
        requestBodyRequired = op.requestBody.required ?? false;
        const content = op.requestBody.content;
        if (content) {
          const jsonSchema = content["application/json"]?.schema;
          if (jsonSchema?.properties) {
            requestBodyProperties = Object.keys(jsonSchema.properties);
          }
        }
      }

      // Extract documented response properties (for excess data exposure check)
      let responseProperties: string[] = [];
      const successResponse = op.responses?.["200"] ?? op.responses?.["201"];
      if (successResponse?.content) {
        const jsonSchema = successResponse.content["application/json"]?.schema;
        if (jsonSchema?.properties) {
          responseProperties = Object.keys(jsonSchema.properties);
        }
      }

      endpoints.push({
        method: method.toUpperCase(),
        path,
        operationId: op.operationId,
        requiresAuth: opSecurity,
        parameters: (op.parameters ?? []).map((p) => ({
          name: p.name,
          in: p.in,
          required: p.required ?? false,
          type: p.schema?.type,
        })),
        requestBodyRequired,
        requestBodyProperties,
        responseProperties,
      });
    }
  }

  return endpoints;
}

// ---- Auto-discovery ------------------------------------------------------

const AUTO_DISCOVERY_PATHS = [
  "/openapi.json",
  "/swagger.json",
  "/api-docs",
  "/v1/api-docs",
  "/.well-known/openapi",
  "/api/openapi.json",
  "/api/swagger.json",
  "/v2/api-docs",
  "/v3/api-docs",
];

async function tryAutoDiscover(baseUrl: string): Promise<Record<string, unknown> | null> {
  const origin = baseUrl.replace(/\/+$/, "");
  for (const path of AUTO_DISCOVERY_PATHS) {
    try {
      const res = await haltableFetch(`${origin}${path}`, {
        signal: AbortSignal.timeout(6_000),
        headers: { Accept: "application/json" },
        redirect: "follow",
      });
      if (res.status !== 200) continue;
      const ct = res.headers.get("content-type") ?? "";
      if (!ct.includes("json") && !ct.includes("yaml")) continue;
      const text = await res.text();
      try {
        const parsed = JSON.parse(text) as Record<string, unknown>;
        // Must look like an OpenAPI/Swagger doc
        if (parsed.paths && (parsed.openapi || parsed.swagger)) {
          return parsed;
        }
      } catch {
        // Not JSON — skip
      }
    } catch {
      // Timeout / network error — try next path
    }
  }
  return null;
}

// ---- The customer's spec, and one safe request ---------------------------

const siteHost = (url: string): string | null => {
  try {
    return new URL(url).host.toLowerCase().replace(/^www\./, "");
  } catch {
    return null;
  }
};

/** The spec to check a site against: the customer's own, or one the site publishes. Null when there is neither. */
export async function findSpec(targetUrl: string, supabaseAdmin: SupabaseClient | null, ownerId: string | null): Promise<{ spec: Record<string, unknown>; source: "stored" | "auto-discovered" } | null> {
  const stored = supabaseAdmin && ownerId ? await loadStoredSpec(supabaseAdmin, ownerId, targetUrl) : null;
  if (stored) return { spec: stored, source: "stored" };
  const published = await tryAutoDiscover(targetUrl);
  return published && { spec: published, source: "auto-discovered" };
}

/** The spec uploaded for this site, or null. Never another site's. Throws when it can't be read: that isn't "none". */
async function loadStoredSpec(supabaseAdmin: SupabaseClient, ownerId: string, targetUrl: string): Promise<Record<string, unknown> | null> {
  const { data, error } = await supabaseAdmin
    .from("api_specs")
    .select("spec_content, target_url")
    .eq("owner", ownerId)
    .order("updated_at", { ascending: false });
  if (error) throw new Error(`Could not read the API specification: ${error.message}`);
  const host = siteHost(targetUrl);
  const match = ((data ?? []) as Array<{ spec_content: Record<string, unknown> | null; target_url: string }>).find((s) => host !== null && siteHost(s.target_url) === host);
  return match?.spec_content ?? null;
}

type SafeMethod = "GET" | "HEAD" | "OPTIONS";

/** One harmless request. Null when it got no useful answer (no reply, 429 or a server error): that proves nothing. */
async function ask(url: string, method: SafeMethod): Promise<Response | null> {
  try {
    const res = await haltableFetch(url, { method, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS), redirect: "manual" });
    return res.status === 429 || res.status >= 500 ? null : res;
  } catch {
    return null;
  }
}

export const FAILED_REASON = "It didn't answer, or answered with a server error.";
export const LIMIT_REASON = `We check up to ${MAX_ENDPOINTS_PER_CHECK} endpoints of this kind in one scan.`;
export const WRITES_REASON = "It changes data, so we can't check it without sending it something.";
const OFF_SITE_REASON = "Its address isn't on this site, so we didn't ask.";
const NO_HARMLESS_ANSWER_REASON = "It doesn't answer a harmless request, so we can't tell whether it asks for sign-in.";
const SHARED_PATH_REASON = "Reading and writing share this address, so a harmless request only shows whether reading asks for sign-in.";

/** A very large spec would store thousands of ids: name the kinds of check instead, which keeps more findings open, never fewer. */
export const compact = (ids: Set<string>): string[] => (ids.size <= MAX_COVERAGE_ROWS ? [...ids] : [...new Set([...ids].map((id) => id.split(":")[0]))]);

function completed(endpoints: ApiEndpoint[], states: Map<ApiEndpoint, Omit<EndpointCoverage, "method" | "path">>, findings: Finding[], incomplete: Set<string>, specSource: "stored" | "auto-discovered"): ApiSpecResult {
  const coverage = endpoints.map((e) => ({ method: e.method, path: e.path, ...(states.get(e) ?? { state: "skipped" as const, reason: WRITES_REASON }) }));
  return {
    status: "completed",
    findings,
    endpointsTested: coverage.filter((c) => c.state === "checked").length,
    specSource,
    coverage: coverage.slice(0, MAX_COVERAGE_ROWS),
    endpointsTotal: endpoints.length,
    ...(incomplete.size ? { incompleteChecks: compact(incomplete) } : {}),
  };
}

// ---- Passive checks (base suite) ----------------------------------------

const UNDOCUMENTED_METHODS = ["POST", "PUT", "DELETE"];
// Only flag undocumented response fields if they look sensitive
const SENSITIVE_FIELD = /^(password|secret|token|key|ssn|credit|card|cvv|private|internal|hash|salt|session|cookie|auth)/i;

/** Response fields the spec doesn't mention. Only their names are kept, never what is in them. */
export async function excessDataFinding(ep: ApiEndpoint, res: Response, signedIn = false): Promise<Finding | null> {
  if (res.status !== 200 || !(res.headers.get("content-type") ?? "").includes("json")) return null;
  let body: unknown;
  try {
    body = JSON.parse(await res.text());
  } catch {
    return null;
  }
  // Handle both direct objects and arrays-of-objects
  const obj = Array.isArray(body) ? body[0] : body;
  if (!obj || typeof obj !== "object") return null;
  const documented = new Set((ep.responseProperties ?? []).map((k) => k.toLowerCase()));
  const undocumented = Object.keys(obj).filter((k) => !documented.has(k.toLowerCase()));
  const sensitive = undocumented.filter((k) => SENSITIVE_FIELD.test(k));
  const namespace = signedIn ? "api-signed-in" : "api-spec";
  const suffix = signedIn ? " (signed in)" : "";
  if (sensitive.length > 0) {
    return {
      severity: "high",
      title: `Potential data leak: ${ep.method} ${ep.path}${suffix}`,
      detail: `Response contains ${undocumented.length} field(s) not documented in the spec. Sensitive-looking undocumented fields: ${sensitive.join(", ")}. This may indicate excessive data exposure.`,
      checkId: `${namespace}.excessive-data:${ep.path}`,
      remediation: API_SPEC_EXCESSIVE_DATA,
    };
  }
  if (undocumented.length > 5) {
    return {
      severity: "low",
      title: `Undocumented response fields: ${ep.method} ${ep.path}${suffix}`,
      detail: `Response contains ${undocumented.length} field(s) not documented in the spec: ${undocumented.slice(0, 5).join(", ")} (+${undocumented.length - 5} more). Review whether these should be exposed.`,
      checkId: `${namespace}.undocumented-fields:${ep.path}`,
      remediation: API_SPEC_EXCESSIVE_DATA,
    };
  }
  return null;
}

/**
 * Read-only checks against the endpoints a spec declares: (a) sign-in that is
 * documented but not asked for, (b) methods the server offers that the spec
 * doesn't mention, (c) sensitive response fields the spec doesn't mention.
 *
 * Called from the base suite in index.ts's runAllChecks.
 */
export async function checkApiSpecPassive(
  targetUrl: string,
  supabaseAdmin: SupabaseClient | null,
  ownerId: string | null
): Promise<ApiSpecResult> {
  try {
    const found = await findSpec(targetUrl, supabaseAdmin, ownerId);
    if (!found) return { status: "not_configured", findings: [], endpointsTested: 0, specSource: "none" };

    const { spec: rawSpec, source: specSource } = found;
    const endpoints = parseOpenApiSpec(rawSpec);
    const findings: Finding[] = [];
    const states = new Map<ApiEndpoint, Omit<EndpointCoverage, "method" | "path">>();
    const incomplete = new Set<string>();
    const baseUrl = specBaseUrl(rawSpec, targetUrl);

    const authId = (ep: ApiEndpoint) => `api-spec.auth-bypass:${ep.method}:${ep.path}`;
    const responseIds = (ep: ApiEndpoint) => [`api-spec.excessive-data:${ep.path}`, `api-spec.undocumented-fields:${ep.path}`];
    const undocumentedMethods = (ep: ApiEndpoint) => UNDOCUMENTED_METHODS.filter((m) => !endpoints.some((e) => e.path === ep.path && e.method === m));
    const methodIds = (ep: ApiEndpoint) => undocumentedMethods(ep).map((m) => `api-spec.method-confusion:${m}:${ep.path}`);
    const allIds = (ep: ApiEndpoint) => [...(ep.requiresAuth ? [authId(ep)] : []), ...(ep.method === "GET" ? [...responseIds(ep), ...methodIds(ep)] : [])];
    const notChecked = (ep: ApiEndpoint, state: "failed" | "skipped", reason: string) => {
      states.set(ep, { state, reason });
      for (const id of allIds(ep)) incomplete.add(id);
    };
    const checkAuth = (ep: ApiEndpoint, res: Response) => {
      if (!ep.requiresAuth || res.status < 200 || res.status >= 300) return;
      findings.push({
        severity: "high",
        title: `API endpoint accessible without auth: ${ep.method} ${ep.path}`,
        detail: `Endpoint is declared as requiring authentication in the OpenAPI spec but returned HTTP ${res.status} without any credentials.`,
        checkId: authId(ep),
        remediation: API_SPEC_AUTH_BYPASS,
      });
    };

    const readable = endpoints.filter((e) => e.method === "GET" || e.method === "HEAD");
    for (const [n, ep] of readable.entries()) {
      if (n >= MAX_ENDPOINTS_PER_CHECK) {
        notChecked(ep, "skipped", LIMIT_REASON);
        continue;
      }
      const url = resolveUrl(baseUrl, ep.path);
      if (!url) {
        notChecked(ep, "skipped", OFF_SITE_REASON);
        continue;
      }
      const res = await ask(url, ep.method as SafeMethod);
      if (!res) {
        notChecked(ep, "failed", FAILED_REASON);
        continue;
      }
      states.set(ep, { state: "checked" });
      checkAuth(ep, res);
      if (ep.method !== "GET") continue;

      if (ep.responseProperties?.length) {
        const finding = await excessDataFinding(ep, res);
        if (finding) findings.push(finding);
        // Turned away (401, a redirect): we didn't see the data, so we can't say what is in it.
        else if (res.status !== 200 && res.status !== 404 && res.status !== 410) for (const id of responseIds(ep)) incomplete.add(id);
      }

      // The server's own list of what it accepts. Asking is harmless; trying a DELETE isn't.
      const allow = (await ask(url, "OPTIONS"))?.headers.get("allow");
      if (!allow) {
        for (const id of methodIds(ep)) incomplete.add(id);
        continue;
      }
      const offered = new Set(allow.split(",").map((m) => m.trim().toUpperCase()));
      const extra = undocumentedMethods(ep).filter((m) => offered.has(m));
      if (extra.length > 0) {
        findings.push({
          severity: "low",
          title: `Undocumented HTTP method offered: ${extra.join(", ")} ${ep.path}`,
          detail: `The spec only documents ${ep.method} for this path, but the server says it also accepts ${extra.join(", ")} (from its Allow header; we didn't send one). A method nobody documented may not have the same access checks.`,
          checkId: `api-spec.method-confusion:${extra[0]}:${ep.path}`,
          remediation: API_SPEC_METHOD_CONFUSION,
        });
      }
    }

    // Endpoints that write: HEAD can show one answering without sign-in.
    const writesBehindAuth = endpoints.filter((e) => !readable.includes(e) && e.requiresAuth);
    for (const [n, ep] of writesBehindAuth.entries()) {
      // The server would answer HEAD as it answers GET, which may be public on purpose.
      if (readable.some((e) => e.path === ep.path)) {
        notChecked(ep, "skipped", SHARED_PATH_REASON);
        continue;
      }
      if (n >= MAX_ENDPOINTS_PER_CHECK) {
        notChecked(ep, "skipped", LIMIT_REASON);
        continue;
      }
      const url = resolveUrl(baseUrl, ep.path);
      if (!url) {
        notChecked(ep, "skipped", OFF_SITE_REASON);
        continue;
      }
      const res = await ask(url, "HEAD");
      if (!res) {
        notChecked(ep, "failed", FAILED_REASON);
        continue;
      }
      if (res.status === 404 || res.status === 405) notChecked(ep, "skipped", NO_HARMLESS_ANSWER_REASON);
      else states.set(ep, { state: "checked" });
      checkAuth(ep, res);
    }

    return completed(endpoints, states, findings, incomplete, specSource);
  } catch (err) {
    return { status: "error", note: (err as Error).message, findings: [], endpointsTested: 0, specSource: "none" };
  }
}

// ---- Active injection checks (extended suite) ----------------------------

/**
 * Runs injection payloads, and empty request bodies, against the endpoints of
 * the spec the customer uploaded for this site. Only called
 * from scanExecution.ts's runExtendedTools when the profile enables it.
 * Uses minimal, safe payloads designed to detect error-based responses
 * rather than blind exploitation.
 */
export async function checkApiSpecInjection(
  targetUrl: string,
  supabaseAdmin: SupabaseClient,
  ownerId: string
): Promise<ApiSpecResult> {
  const empty: ApiSpecResult = { status: "not_configured", findings: [], endpointsTested: 0, specSource: "none" };

  try {
    const rawSpec = await loadStoredSpec(supabaseAdmin, ownerId, targetUrl);
    if (!rawSpec) return empty;

    const endpoints = parseOpenApiSpec(rawSpec);
    if (endpoints.length === 0) {
      return { status: "completed", findings: [], endpointsTested: 0, specSource: "stored" };
    }

    const findings: Finding[] = [];
    const baseUrl = specBaseUrl(rawSpec, targetUrl);

    // SQLi payloads — minimal, designed to trigger error messages not exploit
    const sqliPayloads = ["' OR '1'='1", "1; SELECT 1--", "' UNION SELECT NULL--"];
    const sqliErrorPatterns = [
      /SQL syntax/i, /syntax error/i, /mysql/i, /pg_/i, /ORA-\d/i,
      /SQLITE_/i, /microsoft.*odbc/i, /unexpected end of SQL/i,
      /unterminated quoted string/i, /SQL command not properly ended/i,
    ];

    // XSS payload — harmless canary
    const xssPayload = "<script>alert(1)</script>";

    // What this run couldn't test. No answer, or a server error with no database text in it, proves nothing.
    const incomplete = new Set<string>();
    const send = async (url: string, init: RequestInit = {}): Promise<{ status: number; body: string } | null> => {
      try {
        const res = await haltableFetch(url, { ...init, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS), redirect: "manual" });
        return { status: res.status, body: await res.text() };
      } catch {
        return null;
      }
    };
    const unclear = (r: { status: number } | null) => !r || r.status === 429 || r.status >= 500;
    /** Sends each until one draws a database error. */
    const drawsSqlError = async (id: string, urls: string[]): Promise<boolean> => {
      let missed = false;
      for (const url of urls) {
        const r = await send(url);
        if (r && sqliErrorPatterns.some((p) => p.test(r.body))) return true;
        missed ||= unclear(r);
      }
      if (missed) incomplete.add(id);
      return false;
    };

    const withParams = endpoints.filter((e) => e.parameters.some((p) => p.in === "query" || p.in === "path"));
    const queryEndpoints = withParams.filter((e) => resolveUrl(baseUrl, e.path)).slice(0, MAX_ENDPOINTS_PER_CHECK);
    for (const ep of withParams.filter((e) => !queryEndpoints.includes(e))) for (const kind of ["sqli", "xss", "sqli-path"]) incomplete.add(`api-spec.${kind}:${ep.method}:${ep.path}`);

    for (const ep of queryEndpoints) {
      const queryParams = ep.parameters.filter((p) => p.in === "query");
      const pathParams = ep.parameters.filter((p) => p.in === "path");
      const id = (kind: string, param: string) => `api-spec.${kind}:${ep.method}:${ep.path}:${param}`;
      const withQuery = (name: string, value: string) => `${resolveUrl(baseUrl, ep.path)}?${encodeURIComponent(name)}=${encodeURIComponent(value)}`;
      for (const param of queryParams.slice(3)) for (const kind of ["sqli", "xss"]) incomplete.add(id(kind, param.name));
      for (const param of pathParams.slice(2)) incomplete.add(id("sqli-path", param.name));

      // (d.1) SQL injection on query parameters
      for (const param of queryParams.slice(0, 3)) {
        const checkId = id("sqli", param.name);
        if (await drawsSqlError(checkId, sqliPayloads.map((payload) => withQuery(param.name, payload)))) {
          findings.push({
            severity: "critical",
            title: `Possible SQL injection: ${ep.method} ${ep.path} (param: ${param.name})`,
            detail: `SQL error message detected in response when testing query parameter "${param.name}" with injection payload.`,
            checkId,
            remediation: API_SPEC_SQLI,
          });
        }
      }

      // (d.2) XSS reflection on query parameters
      for (const param of queryParams.slice(0, 3)) {
        const checkId = id("xss", param.name);
        const r = await send(withQuery(param.name, xssPayload));
        // Only flag if the payload is reflected unescaped
        if (r?.body.includes(xssPayload)) {
          findings.push({
            severity: "high",
            title: `Reflected XSS: ${ep.method} ${ep.path} (param: ${param.name})`,
            detail: `The XSS payload was reflected unescaped in the response body for parameter "${param.name}".`,
            checkId,
            remediation: API_SPEC_XSS,
          });
        } else if (unclear(r)) incomplete.add(checkId);
      }

      // (d.3) SQL injection on path parameters
      for (const param of pathParams.slice(0, 2)) {
        const checkId = id("sqli-path", param.name);
        const url = resolveUrl(baseUrl, ep.path.replace(`{${param.name}}`, encodeURIComponent(sqliPayloads[0])));
        if (!url) incomplete.add(checkId);
        else if (await drawsSqlError(checkId, [url])) {
          findings.push({
            severity: "critical",
            title: `Possible SQL injection in path: ${ep.method} ${ep.path} (param: ${param.name})`,
            detail: `SQL error message detected when injecting into path parameter "${param.name}".`,
            checkId,
            remediation: API_SPEC_SQLI,
          });
        }
      }
    }

    // (d.4) No input validation: an empty body where fields are required. This can create a record, which is why it isn't in the passive suite
    const bodyEndpoints = endpoints.filter((e): e is ApiEndpoint & { requestBodyProperties: string[] } =>
      !!e.requestBodyRequired && !!e.requestBodyProperties && e.requestBodyProperties.length > 0 && ["POST", "PUT", "PATCH"].includes(e.method));
    for (const [n, ep] of bodyEndpoints.entries()) {
      const checkId = `api-spec.schema-violation:${ep.method}:${ep.path}`;
      const url = resolveUrl(baseUrl, ep.path);
      const r = url && n < MAX_ENDPOINTS_PER_CHECK ? await send(url, { method: ep.method, headers: { "Content-Type": "application/json" }, body: "{}" }) : null;
      // A 200/201 for an empty body when required fields exist = no validation
      if (r && r.status >= 200 && r.status < 300) {
        findings.push({
          severity: "medium",
          title: `No input validation: ${ep.method} ${ep.path}`,
          detail: `Endpoint accepted an empty JSON body despite documenting required fields: ${ep.requestBodyProperties.join(", ")}. Missing server-side validation can lead to data integrity issues and bypass business logic.`,
          checkId,
          remediation: API_SPEC_SCHEMA_VIOLATION,
        });
      } else if (unclear(r)) incomplete.add(checkId);
    }

    return { status: "completed", findings, endpointsTested: queryEndpoints.length, specSource: "stored", ...(incomplete.size ? { incompleteChecks: compact(incomplete) } : {}) };
  } catch (err) {
    return { status: "error", note: (err as Error).message, findings: [], endpointsTested: 0, specSource: "none" };
  }
}

// ---- Helpers -------------------------------------------------------------

const trimmed = (url: string) => url.replace(/\/+$/, "");

/** Where the API starts: the description's own address when that is on this site, else the site. */
export function specBaseUrl(spec: Record<string, unknown>, targetUrl: string): string {
  const site = trimmed(targetUrl);
  const server = Array.isArray(spec.servers) ? (spec.servers[0] as { url?: unknown } | undefined)?.url : spec.basePath;
  if (typeof server !== "string" || server.includes("{") || !URL.canParse(server, targetUrl)) return site;
  const url = new URL(server, targetUrl);
  return url.origin === new URL(targetUrl).origin && !url.username ? trimmed(url.origin + url.pathname) : site;
}

/**
 * Resolve an OpenAPI path template against a base URL, replacing path params with safe defaults.
 * Null when that isn't on the site itself: a description is only text, and we send nothing to a server nobody proved is theirs.
 */
function resolveUrl(baseUrl: string, path: string): string | null {
  // Replace {param} placeholders with a safe default value
  const resolved = path.replace(/\{[^}]+\}/g, "1");
  const address = `${baseUrl}${resolved}`;
  if (!URL.canParse(address)) return null;
  const url = new URL(address);
  return url.origin === new URL(baseUrl).origin && !url.username && !url.password ? address : null;
}

// ---- Legacy compat: keep the old export for the existing test file -------

/** @deprecated Use checkApiSpecPassive instead. Kept for backward compat with apiSpec.test.ts. */
export async function runApiSpecChecks(
  supabaseAdmin: SupabaseClient,
  ownerId: string,
  targetUrl: string
): Promise<{ status: string; findings: Finding[]; note?: string }> {
  const result = await checkApiSpecPassive(targetUrl, supabaseAdmin, ownerId);
  if (result.status === "not_configured") return { status: "not_applicable", note: "No API spec stored for this target", findings: [] };
  if (result.status === "error") return { status: "error", note: result.note, findings: result.findings };
  return { status: "checked", findings: result.findings };
}
