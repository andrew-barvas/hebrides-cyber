// The published contract for /api/v1: an OpenAPI 3.1 document, served at
// /openapi.json (src/app/openapi.json/route.ts) and described for people in
// docs/API.md. Built from the code's own scopes, words and schemas.
//
// openapi.test.ts fails when a route, method, scope, status or response field
// and this file disagree, so a new /api/v1 route needs an entry here.
import { z } from "zod";
import { ACTIVITY_AREAS } from "../activityAreas";
import type { ApiScope } from "../apiScopes";
import { exploitLaunched } from "../exploitLaunch";
import { EXPOSURE_SORTS, FILTER_KEYS, MAX_FILTER_VALUES, WORK_STATUS_FILTERS, DEADLINES } from "../threatWatch/filters";
import { ASSET_KINDS, CONFIDENCES, VERDICTS } from "../threatWatch/reasons";
import { EXPOSURE_STATUSES } from "../threatWatch/transitions";
import { CRITICALITIES, ENVIRONMENTS } from "../targetCriticality";
import {
  activityListSchema,
  allExposuresSchema,
  dependencyDiffSchema,
  deviceListSchema,
  engagementFindingsSchema,
  engagementListSchema,
  engagementReportSchema,
  engagementSchema,
  errorSchema,
  exploitabilitySchema,
  exposureListSchema,
  exposureUpdatedSchema,
  findingsSchema,
  planSchema,
  scanListSchema,
  scanQueuedSchema,
  scanReportSchema,
  siteAddedSchema,
  siteListSchema,
  softwareListSavedSchema,
  softwareListsSchema,
  summarySchema,
  SEVERITIES,
  threatListSchema,
  threatSchema,
  trendSchema,
} from "./schemas";

type Json = Record<string, unknown>;
type Param = { name: string; description?: string; schema: Json };
export type Operation = {
  method: "get" | "post" | "patch";
  path: string;
  id: string;
  summary: string;
  description?: string;
  scope: ApiScope;
  /** Built but not launched. The tests check it like any other; nothing public names it until exploitLaunched(). */
  unlaunched?: true;
  /** What a path parameter means here, when PATH_PARAMS says something else. */
  pathParams?: Record<string, string>;
  query?: Param[];
  /** Optional request headers, besides Authorization. */
  headers?: Param[];
  body?: { schema: z.ZodType };
  /** The success status and what comes with it. */
  ok: { status: 200 | 201 | 202; description: string; json?: z.ZodType; files?: Record<string, string> };
  /** What a 200 means where success is usually 201: the same body, with nothing new made. */
  unchanged?: string;
  /** Error statuses this route can answer with, besides 405 and 500. */
  errors: number[];
  /** Set when it is going: when we said so, and the first day it may stop working (dates, NOTICE_MONTHS apart or more). */
  retiring?: { announced: string; stops: string; instead: string };
};

/** The least notice we give before a v1 route, field or value is removed or changes meaning. */
export const NOTICE_MONTHS = 6;

const oneOf = (values: readonly string[], extra: Json = {}): Json => ({ type: "string", enum: [...values], ...extra });
const text = (extra: Json = {}): Json => ({ type: "string", ...extra });
const int = (minimum: number, maximum?: number, fallback?: number): Json => ({ type: "integer", minimum, ...(maximum ? { maximum } : {}), ...(fallback !== undefined ? { default: fallback } : {}) });
const list = (values: readonly string[]) => `One, or several separated by commas (up to ${MAX_FILTER_VALUES}): ${values.join(", ")}.`;

const format = (values: string[]): Param => ({ name: "format", schema: oneOf(values, { default: values[0] }) });
const paging: Param[] = [
  { name: "limit", schema: int(1, 100, 50) },
  { name: "cursor", description: "next_cursor from the page before.", schema: text() },
];

const FILTERS: Record<(typeof FILTER_KEYS)[number], Omit<Param, "name">> = {
  threat: { description: "Threat slugs, separated by commas.", schema: text() },
  verdict: { description: list(VERDICTS), schema: text() },
  confidence: { description: list(CONFIDENCES), schema: text() },
  status: { description: list(WORK_STATUS_FILTERS), schema: text() },
  asset_kind: { description: list(ASSET_KINDS), schema: text() },
  asset: { description: "One asset's id.", schema: text({ format: "uuid" }) },
  tag: { description: "Tag ids separated by commas, or none.", schema: text() },
  criticality: { description: list(CRITICALITIES), schema: text() },
  environment: { description: list([...ENVIRONMENTS, "none"]), schema: text() },
  assignee: { description: "me, unassigned or a user id. me is the account the key belongs to.", schema: text() },
  deadline: { description: list(DEADLINES), schema: text() },
  kev: { description: "Whether the threat has a CVE in CISA's exploited list.", schema: oneOf(["true", "false"]) },
  min_epss: { schema: { type: "number", minimum: 0, maximum: 1 } },
  first_seen_from: { schema: text({ format: "date" }) },
  first_seen_to: { schema: text({ format: "date" }) },
  q: { description: "Words to look for. Email addresses are refused.", schema: text({ maxLength: 100 }) },
};

const scanFile = [401, 403, 404];
const threatErrors = [400, 401, 403, 404, 429, 503];
const engagementId = { id: "The penetration test's id." };

export const OPERATIONS: Operation[] = [
  {
    method: "get", path: "/api/v1/summary", id: "getSummary", scope: "summary:read",
    summary: "Your whole account in counts: the dashboard's Overview",
    description: "Every plan. A null section either isn't used or couldn't be read; could_not_check names the ones that couldn't. 60 requests an hour.",
    ok: { status: 200, description: "The counts now.", json: summarySchema }, errors: [401, 403, 429],
  },
  {
    method: "get", path: "/api/v1/scans", id: "listScans", scope: "scans:read",
    summary: "List your scans, newest first",
    query: [{ name: "limit", schema: int(1, 100, 20) }, paging[1], { name: "target_url", description: "Only scans of exactly this URL.", schema: text({ format: "uri" }) }],
    ok: { status: 200, description: "Your scans.", json: scanListSchema }, errors: [400, 401, 403],
  },
  {
    method: "post", path: "/api/v1/scans", id: "createScan", scope: "scans:write",
    summary: "Queue a scan of a site you've verified",
    description: "Returns at once. Poll getScan, or register a webhook for scan.completed and scan.failed. To retry safely, send an Idempotency-Key: a retry gets the first answer again, with the header Idempotency-Replayed: true. 409 means the first request is still running, 422 that the key was used for a different request, and 503 that we couldn't check the key, so nothing was started.",
    headers: [{ name: "Idempotency-Key", description: "Your own unique value for this request, such as a UUID. Send the same one when you retry. Kept for 24 hours.", schema: text({ minLength: 1, maxLength: 200 }) }],
    body: { schema: z.object({ target_url: z.string().url() }) },
    ok: { status: 202, description: "Queued, or already under way.", json: scanQueuedSchema }, errors: [400, 401, 402, 403, 409, 422, 429, 503],
  },
  {
    method: "get", path: "/api/v1/scans/{id}", id: "getScan", scope: "scans:read",
    summary: "One scan's result, with what's new since the scan before",
    ok: { status: 200, description: "The result, or the scan's status while it runs.", json: scanReportSchema }, errors: scanFile,
  },
  {
    method: "get", path: "/api/v1/scans/{id}/export", id: "exportScan", scope: "scans:read",
    summary: "One scan's findings as a file",
    query: [format(["csv", "json", "sarif", "defectdojo"])],
    ok: { status: 200, description: "The file.", files: { "text/csv": "Spreadsheet", "application/json": "json and defectdojo", "application/sarif+json": "SARIF 2.1.0" } }, errors: scanFile,
  },
  {
    method: "get", path: "/api/v1/scans/{id}/compliance", id: "getScanCompliance", scope: "scans:read",
    summary: "One scan's findings by framework control",
    description: "An automated indicator: not an audit, certification or attestation.",
    query: [format(["md", "csv", "json"])],
    ok: { status: 200, description: "The report.", files: { "text/markdown": "Report", "text/csv": "Spreadsheet", "application/json": "Data" } }, errors: [400, ...scanFile],
  },
  {
    method: "get", path: "/api/v1/scans/{id}/exploitability", id: "getScanExploitability", scope: "scans:read",
    summary: "How usable each rated finding looks",
    description: "Pro plan and above. Read from the stored scan; nothing is sent to your site.",
    ok: { status: 200, description: "The ratings.", json: exploitabilitySchema }, errors: [401, 403, 404, 503],
  },
  {
    method: "get", path: "/api/v1/scans/{id}/plan", id: "planScore", scope: "scans:read",
    summary: "The fewest fixes that reach a rating",
    query: [
      { name: "target", description: "Without it, the next rating up.", schema: oneOf(["needs-attention", "good", "strong"]) },
      { name: "fixed", description: "Up to 200 check ids, separated by commas, to count as fixed.", schema: text() },
    ],
    ok: { status: 200, description: "The plan: an estimate.", json: planSchema }, errors: [400, ...scanFile, 409],
  },
  {
    method: "get", path: "/api/v1/scans/{id}/remediation-pack", id: "getRemediationPack", scope: "scans:read",
    summary: "How to fix each finding, as Markdown",
    ok: { status: 200, description: "The file.", files: { "text/markdown": "Fixes by category" } }, errors: scanFile,
  },
  {
    method: "get", path: "/api/v1/scans/{id}/sbom", id: "getScanSbom", scope: "scans:read",
    summary: "The scan's dependencies as a CycloneDX 1.5 SBOM",
    description: "Needs a connected repository with a lockfile or manifest.",
    ok: { status: 200, description: "The SBOM.", files: { "application/vnd.cyclonedx+json": "CycloneDX 1.5" } }, errors: scanFile,
  },
  {
    method: "get", path: "/api/v1/targets/{host}/trend", id: "getScoreTrend", scope: "scans:read",
    summary: "One site's score over time",
    query: [{ name: "limit", schema: int(1, 100, 20) }],
    ok: { status: 200, description: "Scores, oldest first.", json: trendSchema }, errors: [400, 401, 403],
  },
  {
    method: "post", path: "/api/v1/dependency-diff", id: "diffDependencies", scope: "scans:read",
    summary: "The vulnerable packages a change introduces",
    description: "Pro plan and above. Nothing is stored. A 502 means the lookup failed, not that the change is clean.",
    body: {
      schema: z.object({
        files: z
          .array(z.object({ name: z.string().min(1).max(300), base: z.string().nullable().optional(), head: z.string().nullable().optional(), base_companion: z.string().nullable().optional(), head_companion: z.string().nullable().optional() }))
          .min(1)
          .max(20),
      }),
    },
    ok: { status: 200, description: "What the change adds.", json: dependencyDiffSchema }, errors: [400, 401, 403, 429, 502],
  },
  {
    method: "get", path: "/api/v1/findings", id: "listFindings", scope: "findings:read",
    summary: "Open findings across your sites",
    description: "sort=priority is the \"fix this first\" list. An unknown filter value is ignored here.",
    query: [
      { name: "sort", schema: oneOf(["severity", "priority"], { default: "severity" }) },
      { name: "view", description: "Defaults to rows with sort=priority.", schema: oneOf(["grouped", "rows"], { default: "grouped" }) },
      { name: "site", schema: text() },
      { name: "severity", description: `One or more, separated by commas: ${SEVERITIES.join(", ")}.`, schema: text() },
      { name: "kev", description: "1 for known-exploited only.", schema: oneOf(["1", "true"]) },
      { name: "epssMin", schema: { type: "number", minimum: 0, maximum: 1 } },
      { name: "category", schema: text() },
      { name: "triage", schema: oneOf(["open", "triaged", "all", "accepted_risk", "false_positive", "snoozed", "not_applicable"], { default: "open" }) },
      { name: "status", schema: oneOf(["open", "in_progress", "mitigated", "awaiting_validation"]) },
      { name: "sla", schema: oneOf(["breached", "due_soon", "on_track"]) },
      { name: "minAgeDays", schema: int(0) },
      { name: "q", description: "Words that must all appear in the title, detail, site, check id or CVE numbers. Up to 100 characters.", schema: text() },
      { name: "assignee", description: "unassigned or a user id.", schema: text() },
      { name: "page", schema: int(1, undefined, 1) },
      { name: "pageSize", schema: int(1, 100) },
      { name: "format", schema: oneOf(["json", "csv"], { default: "json" }) },
    ],
    ok: { status: 200, description: "Findings, or a CSV file.", json: findingsSchema, files: { "text/csv": "Every match, unpaged" } }, errors: [401, 403],
  },
  {
    method: "get", path: "/api/v1/sites", id: "listSites", scope: "sites:read",
    summary: "Your monitored sites",
    description: "120 requests an hour, shared with addSite.",
    ok: { status: 200, description: "Every site, by name.", json: siteListSchema }, errors: [401, 403, 429],
  },
  {
    method: "post", path: "/api/v1/sites", id: "addSite", scope: "sites:write",
    summary: "Start monitoring a site you've proved is yours",
    description: "Prove it in the dashboard first: a key can't. Safe to repeat.",
    body: { schema: z.object({ target_url: z.string().max(300).describe("Its https address with nothing after the name, such as https://www.example.com.") }) },
    ok: { status: 201, description: "Added.", json: siteAddedSchema }, unchanged: "Already monitored.", errors: [400, 401, 403, 409, 429],
  },
  {
    method: "get", path: "/api/v1/devices", id: "listDevices", scope: "devices:read",
    summary: "Your devices and their patch status",
    description: "Pro plan and above. Read-only. 60 requests an hour.",
    ok: { status: 200, description: "Every device that isn't revoked, by name.", json: deviceListSchema }, errors: [401, 403, 429],
  },
  {
    method: "get", path: "/api/v1/threats", id: "listThreats", scope: "threats:read",
    summary: "Published threats, with how many of your assets each affects",
    description: "Agency and Lookout Assured plans, as every /api/v1/threats route.",
    query: [{ name: "status", schema: oneOf(["affects_me"]) }, ...paging],
    ok: { status: 200, description: "Threats that affect you first, then newest.", json: threatListSchema }, errors: threatErrors,
  },
  {
    method: "get", path: "/api/v1/threats/{slug}", id: "getThreat", scope: "threats:read",
    summary: "One threat: what it affects, the fix and its sources",
    ok: { status: 200, description: "The threat.", json: threatSchema }, errors: threatErrors.filter((s) => s !== 400),
  },
  {
    method: "get", path: "/api/v1/threats/exposures", id: "listExposures", scope: "threats:read",
    summary: "Your exposures across every published threat",
    description: "An unknown filter or value is a 400, never ignored.",
    query: [...FILTER_KEYS.map((name) => ({ name, ...FILTERS[name] })), { name: "sort", schema: oneOf(EXPOSURE_SORTS) }, ...paging],
    ok: { status: 200, description: "Your exposures.", json: allExposuresSchema }, errors: threatErrors,
  },
  {
    method: "get", path: "/api/v1/threats/{slug}/exposures", id: "listThreatExposures", scope: "threats:read",
    summary: "Your exposures to one threat, newest change first",
    query: [{ name: "verdict", schema: oneOf(VERDICTS) }, { name: "status", schema: oneOf(EXPOSURE_STATUSES) }, { name: "asset_kind", schema: oneOf(ASSET_KINDS) }, ...paging],
    ok: { status: 200, description: "Your exposures.", json: exposureListSchema }, errors: threatErrors,
  },
  {
    method: "patch", path: "/api/v1/threats/{slug}/exposures/{id}", id: "updateExposure", scope: "threats:write",
    summary: "Change an exposure's status, assignee or patched date",
    description: "Send at least one field. Accepting a risk needs a person, so it's in the dashboard only.",
    body: {
      schema: z.object({
        status: z.enum(["open", "in_progress", "patched_unverified"]).optional(),
        assignee: z.string().uuid().nullable().optional(),
        patched_at: z.string().datetime({ offset: true }).nullable().optional(),
      }),
    },
    ok: { status: 200, description: "The exposure as it now stands.", json: exposureUpdatedSchema }, errors: [400, 401, 403, 404, 409, 429, 503],
  },
  {
    method: "get", path: "/api/v1/threats/{slug}/vex", id: "getThreatVex", scope: "threats:read",
    summary: "Your position on one threat as a CycloneDX 1.5 VEX document",
    ok: { status: 200, description: "The document.", files: { "application/vnd.cyclonedx+json": "CycloneDX 1.5 VEX" } }, errors: threatErrors.filter((s) => s !== 400),
  },
  {
    method: "get", path: "/api/v1/software-lists", id: "listSoftwareLists", scope: "threats:read",
    summary: "Your software parts lists, with the known flaws in each",
    description: "Pro plan and above. Each list is checked again about once a day.",
    ok: { status: 200, description: "Your lists, by name.", json: softwareListsSchema }, errors: [401, 403, 404, 429, 503],
  },
  {
    method: "post", path: "/api/v1/software-lists", id: "sendSoftwareList", scope: "software:write",
    summary: "Send a software parts list (SBOM) from a build, and check it",
    description: "Pro plan and above. The same name replaces a list. We keep each part's registry, name and version, and nothing else from the file. The list is saved even when the check fails: status is then check_failed, which is never a clean result. 30 checks an hour, shared with the dashboard.",
    body: {
      schema: z.object({
        name: z.string().max(120).describe("What the list is for, such as the product's name. Keep it the same from build to build."),
        sbom: z.record(z.string(), z.unknown()).describe("The CycloneDX or SPDX 2 document, as JSON. Up to 10 MB."),
      }),
    },
    ok: { status: 201, description: "Saved. Read status before the counts.", json: softwareListSavedSchema }, errors: [400, 401, 403, 404, 429, 503],
  },
  {
    method: "get", path: "/api/v1/activity", id: "listActivity", scope: "activity:read",
    summary: "Your activity log, oldest first, for your own tools to collect",
    description: "Every plan. The same events as the activity page, about a minute after they happen. Keep next_cursor and send it on the next visit: you get each event once. Entries are kept for 12 months. 120 requests an hour.",
    query: [
      { name: "from", description: "Where to start the first time: a date and time, at most 366 days ago. 30 days ago if left out. Don't send it with cursor.", schema: text({ format: "date-time" }) },
      { name: "area", description: "Only this part of the log.", schema: oneOf(Object.keys(ACTIVITY_AREAS)) },
      { name: "limit", schema: int(1, 500, 100) },
      { name: "cursor", description: "next_cursor from your last visit.", schema: text() },
    ],
    ok: { status: 200, description: "The events since then.", json: activityListSchema }, errors: [400, 401, 403, 429],
  },
  {
    method: "get", path: "/api/v1/engagements", id: "listEngagements", scope: "engagements:read", unlaunched: true,
    summary: "Your penetration tests, newest first",
    description: "Read-only: a key can't start, extend or widen a test. 120 requests an hour across the penetration test routes.",
    query: paging,
    ok: { status: 200, description: "Your penetration tests.", json: engagementListSchema }, errors: [400, 401, 403, 429, 503],
  },
  {
    method: "get", path: "/api/v1/engagements/{id}", id: "getEngagement", scope: "engagements:read", unlaunched: true, pathParams: engagementId,
    summary: "One penetration test: its scope, coverage and retests",
    ok: { status: 200, description: "The penetration test.", json: engagementSchema }, errors: [401, 403, 404, 429, 503],
  },
  {
    method: "get", path: "/api/v1/engagements/{id}/findings", id: "listEngagementFindings", scope: "engagements:read", unlaunched: true, pathParams: engagementId,
    summary: "What a penetration test confirmed, worst first",
    description: "Confirmed findings only, from the report once it is published. The evidence is in the report.",
    query: paging,
    ok: { status: 200, description: "The confirmed findings.", json: engagementFindingsSchema }, errors: [400, 401, 403, 404, 429, 503],
  },
  {
    method: "get", path: "/api/v1/engagements/{id}/report", id: "getEngagementReport", scope: "engagements:read", unlaunched: true, pathParams: engagementId,
    summary: "A penetration test's published report",
    description: "The same file as Download JSON on the engagement page. 404 until it is published.",
    ok: { status: 200, description: "The report.", json: engagementReportSchema }, errors: [401, 403, 404, 429, 503],
  },
];

/** The operations we tell the public about. */
export const publishedOperations = (): Operation[] => OPERATIONS.filter((o) => !o.unlaunched || exploitLaunched());

export const ERROR_TEXT: Record<number, string> = {
  400: "Something in the request isn't valid; `error` says what.",
  401: "No key, a wrong or revoked key, or a key used from an address it isn't allowed from.",
  402: "The free scan has been used.",
  403: "Not yours, not on your plan, the site isn't verified, or the key lacks the scope (insufficient_scope).",
  404: "Not found, or not yours.",
  409: "It can't be done in its present state.",
  422: "The Idempotency-Key was already used for a different request.",
  429: "Too many requests. Wait for the Retry-After header.",
  500: "Our fault. Safe to try again.",
  502: "A service we asked didn't answer. This is never a clean result.",
  503: "Switched off or not available yet.",
};

/** JSON Schema for a response or body. Extra fields aren't ruled out: adding one isn't a breaking change. */
export function toSchema(schema: z.ZodType): Json {
  const out = z.toJSONSchema(schema, {
    override: ({ jsonSchema }) => {
      if (jsonSchema.additionalProperties === false) delete jsonSchema.additionalProperties;
    },
  }) as Json;
  delete out.$schema;
  return out;
}

export const PATH_PARAMS: Record<string, string> = { id: "The scan's or exposure's id.", host: "A hostname, such as shop.example.com.", slug: "The threat's short name." };

function toOperation(op: Operation): Json {
  const pathParams = [...op.path.matchAll(/\{(\w+)\}/g)].map(([, name]) => ({ name, in: "path", required: true, description: op.pathParams?.[name] ?? PATH_PARAMS[name], schema: { type: "string" } }));
  const content: Json = {};
  for (const [type, description] of Object.entries(op.ok.files ?? {})) content[type] = { schema: { description } };
  if (op.ok.json) content["application/json"] = { schema: toSchema(op.ok.json) };
  const same = op.unchanged ? { 200: { description: op.unchanged, content } } : {};
  const errors = [...op.errors, 500].map((status) => [status, { $ref: `#/components/responses/Error${status}` }]);
  return {
    operationId: op.id,
    summary: op.summary,
    ...(op.description || op.retiring ? { description: [op.description, op.retiring && `Stops working on ${op.retiring.stops}. ${op.retiring.instead}`].filter(Boolean).join(" ") } : {}),
    ...(op.retiring ? { deprecated: true } : {}),
    // The scheme is an HTTP bearer token; since OpenAPI 3.1 its list names the scopes needed.
    security: [{ apiKey: [op.scope] }],
    parameters: [...pathParams, ...(op.query ?? []).map((q) => ({ in: "query", required: false, ...q })), ...(op.headers ?? []).map((h) => ({ in: "header", required: false, ...h }))],
    ...(op.body ? { requestBody: { required: true, content: { "application/json": { schema: toSchema(op.body.schema) } } } } : {}),
    responses: { ...same, [op.ok.status]: { description: op.ok.description, content }, ...Object.fromEntries(errors) },
  };
}

export function buildOpenApi(siteUrl: string, operations: Operation[] = publishedOperations()): Json {
  const paths: Record<string, Json> = {};
  for (const op of operations) paths[op.path] = { ...paths[op.path], [op.method]: toOperation(op) };
  return {
    openapi: "3.1.0",
    info: {
      title: "Hebrides Cyber API",
      version: "1",
      description:
        `Run scans and read results. New fields, routes and optional parameters may be added to v1 at any time, so ignore what you don't know. We give at least ${NOTICE_MONTHS} months' notice, here and at /docs/api, before one is removed or changes meaning, unless leaving it would put customers at risk.`,
    },
    servers: [{ url: siteUrl.replace(/\/$/, "") }],
    paths,
    components: {
      securitySchemes: { apiKey: { type: "http", scheme: "bearer", description: "An API key from the dashboard's Integrations page (hc_live_…)." } },
      schemas: { Error: toSchema(errorSchema) },
      responses: Object.fromEntries(
        Object.entries(ERROR_TEXT).map(([status, description]) => [`Error${status}`, { description, content: { "application/json": { schema: { $ref: "#/components/schemas/Error" } } } }]),
      ),
    },
  };
}
