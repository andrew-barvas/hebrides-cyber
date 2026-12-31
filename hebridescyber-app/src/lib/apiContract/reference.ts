// The API contract laid out for people: what /docs/api shows. Read from the same
// operations as /openapi.json, so the page can't describe a route, field or
// scope the API doesn't have.
import { SCOPE_LABELS, offeredScopes, type ApiScope } from "../apiScopes";
import { ERROR_TEXT, NOTICE_MONTHS, PATH_PARAMS, publishedOperations, toSchema, type Operation } from "./openapi";

type Schema = {
  type?: string | string[];
  enum?: unknown[];
  const?: unknown;
  format?: string;
  description?: string;
  default?: unknown;
  minimum?: number;
  maximum?: number;
  maxLength?: number;
  properties?: Record<string, Schema>;
  required?: string[];
  items?: Schema;
  anyOf?: Schema[];
};

export type Field = { name: string; type: string; required: boolean; description: string };

const MAX_SAFE = Number.MAX_SAFE_INTEGER;

/** The value itself, without the "or null" half of a nullable one. */
function core(schema: Schema): { schema: Schema; nullable: boolean } {
  const options = schema.anyOf;
  if (!options) return { schema, nullable: false };
  const real = options.filter((o) => o.type !== "null");
  const nullable = real.length < options.length;
  return real.length === 1 ? { schema: { ...real[0], description: schema.description ?? real[0].description }, nullable } : { schema: { ...schema, anyOf: real }, nullable };
}

/** A type in words: "one of high, low", "list of objects", "whole number, 1 to 100, or null". */
export function typeText(input: Schema): string {
  const { schema, nullable } = core(input);
  const types = Array.isArray(schema.type) ? schema.type : schema.type ? [schema.type] : [];
  const orNull = nullable || types.includes("null") ? ", or null" : "";
  if (schema.anyOf) return schema.anyOf.map(typeText).join(" or ") + orNull;
  if (schema.const !== undefined) return `always ${JSON.stringify(schema.const)}${orNull}`;
  if (schema.enum) return `${schema.enum.length === 1 ? "" : "one of "}${schema.enum.join(", ")}${orNull}`;
  const main = types.find((t) => t !== "null");
  if (main === "array") {
    const item = schema.items ? typeText(schema.items) : "";
    return `${item === "object" ? "list of objects" : item === "text" || !item ? "list of text" : item.startsWith("one of ") ? `list, each ${item}` : `list of: ${item}`}${orNull}`;
  }
  const words: Record<string, string> = { string: "text", integer: "whole number", number: "number", boolean: "true or false", object: "object" };
  const { minimum: min, maximum: max } = schema;
  const low = min !== undefined && min > -MAX_SAFE;
  const high = max !== undefined && max < MAX_SAFE;
  const range = low && high ? `, ${min} to ${max}` : low ? `, ${min} or more` : high ? `, up to ${max}` : "";
  const shape = schema.format ? { uri: ", a URL", uuid: ", an id", date: ", a date", "date-time": ", an ISO 8601 time" }[schema.format] ?? "" : "";
  const longest = schema.maxLength ? `, up to ${schema.maxLength} characters` : "";
  return `${(main && words[main]) || "any value"}${shape}${range}${longest}${orNull}`;
}

/** Every field of an object, inner ones as "outer.inner" and "list[].inner". */
export function fields(input: Schema, prefix = ""): Field[] {
  const { schema } = core(input);
  return Object.entries(schema.properties ?? {}).flatMap(([key, value]) => {
    const inner = core(value).schema;
    const items = inner.items ? core(inner.items).schema : undefined;
    const name = `${prefix}${key}`;
    const row: Field = { name, type: typeText(value), required: schema.required?.includes(key) ?? false, description: value.description ?? inner.description ?? "" };
    return [row, ...fields(inner, `${name}.`), ...(items?.properties ? fields(items, `${name}[].`) : [])];
  });
}

export type ReferenceEntry = {
  id: string;
  method: string;
  path: string;
  summary: string;
  description?: string;
  scope: ApiScope;
  retiring?: Operation["retiring"];
  params: Array<Field & { place: "path" | "query" }>;
  headers: Field[];
  body: Field[];
  success: { status: number; description: string };
  unchanged?: string;
  response: Field[];
  files: Array<{ type: string; description: string }>;
  errors: number[];
};

export function describeOperation(op: Operation): ReferenceEntry {
  const withDefault = (s: Schema) => typeText(s) + (s.default === undefined ? "" : `; ${s.default} unless you say`);
  return {
    id: op.id,
    method: op.method.toUpperCase(),
    path: op.path,
    summary: op.summary,
    description: op.description,
    scope: op.scope,
    retiring: op.retiring,
    params: [
      ...[...op.path.matchAll(/\{(\w+)\}/g)].map(([, name]) => ({ place: "path" as const, name, type: "text", required: true, description: op.pathParams?.[name] ?? PATH_PARAMS[name] ?? "" })),
      ...(op.query ?? []).map((q) => ({ place: "query" as const, name: q.name, type: withDefault(q.schema as Schema), required: false, description: q.description ?? "" })),
    ],
    headers: (op.headers ?? []).map((h) => ({ name: h.name, type: typeText(h.schema as Schema), required: false, description: h.description ?? "" })),
    body: op.body ? fields(toSchema(op.body.schema) as Schema) : [],
    success: { status: op.ok.status, description: op.ok.description },
    unchanged: op.unchanged,
    response: op.ok.json ? fields(toSchema(op.ok.json) as Schema) : [],
    files: Object.entries(op.ok.files ?? {}).map(([type, description]) => ({ type, description })),
    errors: op.errors,
  };
}

const GROUPS: Array<{ id: string; title: string; has: (path: string) => boolean }> = [
  { id: "summary", title: "Summary", has: (p) => p === "/api/v1/summary" },
  { id: "scans", title: "Scans", has: (p) => /^\/api\/v1\/(scans|targets)\b/.test(p) },
  { id: "findings", title: "Findings and dependencies", has: (p) => /^\/api\/v1\/(findings|dependency-diff)\b/.test(p) },
  { id: "estate", title: "Sites and devices", has: (p) => /^\/api\/v1\/(sites|devices)\b/.test(p) },
  { id: "threats", title: "Threat Watch", has: (p) => /^\/api\/v1\/(threats|software-lists)\b/.test(p) },
  { id: "activity", title: "Activity log", has: (p) => p === "/api/v1/activity" },
  { id: "engagements", title: "Penetration tests", has: (p) => p.startsWith("/api/v1/engagements") },
  // Last, so a route nobody has placed yet is still on the page.
  { id: "more", title: "More", has: () => true },
];

export function referenceGroups(operations: Operation[] = publishedOperations()): Array<{ id: string; title: string; entries: ReferenceEntry[] }> {
  const out = GROUPS.map((g) => ({ id: g.id, title: g.title, entries: [] as ReferenceEntry[] }));
  for (const op of operations) out[GROUPS.findIndex((g) => g.has(op.path))].entries.push(describeOperation(op));
  return out.filter((g) => g.entries.length > 0);
}

export const ERRORS = Object.entries(ERROR_TEXT).map(([status, text]) => ({ status: Number(status), text }));
export const publishedScopeHelp = () => offeredScopes(false).map((scope) => ({ scope, help: SCOPE_LABELS[scope].help }));
export { NOTICE_MONTHS };
