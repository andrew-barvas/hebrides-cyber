// The register list's filters, sort and cursor (docs/ASSET-REGISTER.md §8.1,
// §13). Every filter maps onto an indexed column; anything else is refused
// rather than run slowly. URLs carry ids and fixed values only, never an
// email address or a name (§14). Pure.
import { z } from "zod";
import { CRITICALITIES, ENVIRONMENTS } from "../targetCriticality";
import { INTERNET_FACING_EVIDENCE_DAYS } from "./internetFacing";
import { ASSET_KINDS } from "./keys";
import { OWNERSHIP_STATES } from "./ownershipState";
import { ASSET_STATUSES, SOURCE_KINDS } from "./sync";

export const PAGE_SIZE = 50;
export const SORTS = ["name", "criticality", "last_seen"] as const;
export type RegisterSort = (typeof SORTS)[number];

const uuid = z.string().uuid();
const list = <T extends readonly [string, ...string[]]>(values: T) =>
  z
    .union([z.enum(values), z.array(z.enum(values))])
    .optional()
    .transform((v) => (v === undefined ? undefined : Array.isArray(v) ? [...new Set(v)] : [v]));

/** The query string the list route accepts. Unknown keys are dropped. */
export const registerQuerySchema = z.object({
  account: uuid.optional(),
  kind: list(ASSET_KINDS),
  /** Retired is hidden unless asked for. */
  status: list(ASSET_STATUSES),
  criticality: list(CRITICALITIES),
  environment: list([...ENVIRONMENTS, "none"] as const),
  internet_facing: z.enum(["yes", "no", "unknown"]).optional(),
  ownership: z.enum(OWNERSHIP_STATES).optional(),
  /** "me", "unassigned", or a team member's user id. */
  responsible: z.union([z.literal("me"), z.literal("unassigned"), uuid]).optional(),
  seen_by: z.enum(SOURCE_KINDS).optional(),
  last_seen_before: z
    .string()
    .regex(/^\d{4}-\d{2}-\d{2}$/)
    .optional(),
  q: z.string().trim().max(100).optional(),
  sort: z.enum(SORTS).optional().default("name"),
  cursor: z.string().max(600).optional(),
});

export type RegisterQuery = z.output<typeof registerQuerySchema>;

export type ParsedQuery = { ok: true; query: RegisterQuery } | { ok: false; error: string };

export function parseRegisterQuery(raw: Record<string, string | string[] | undefined>): ParsedQuery {
  const result = registerQuerySchema.safeParse(raw);
  if (!result.success) {
    const field = result.error.issues[0]?.path.join(".") || "query";
    return { ok: false, error: `Invalid filter: ${field}.` };
  }
  if (result.data.cursor && !decodeCursor(result.data.cursor, result.data.sort)) return { ok: false, error: "Invalid filter: cursor." };
  return { ok: true, query: result.data };
}

/** Statuses the list shows: as asked, else everything but retired. */
export const effectiveStatuses = (q: RegisterQuery): string[] => q.status ?? ["active", "unknown"];

/** `%` and `_` are wildcards in ILIKE; a prefix search matches them literally. */
export function likePrefix(q: string): string {
  return `${q.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
}

/** A PostgREST filter value, double-quoted so commas, dots and brackets stay literal. */
export function quoteValue(v: string): string {
  return `"${v.replace(/[\\"]/g, (c) => `\\${c}`)}"`;
}

export type Cursor = { s: string | number | null; l: string; i: string };

const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64url");
const unb64 = (s: string) => Buffer.from(s, "base64url").toString("utf8");

export function encodeCursor(c: Cursor): string {
  return b64(JSON.stringify(c));
}

const cursorShape = z.object({ s: z.union([z.string(), z.number(), z.null()]), l: z.string().max(300), i: uuid });

export function decodeCursor(raw: string, sort: RegisterSort): Cursor | null {
  try {
    const parsed = cursorShape.safeParse(JSON.parse(unb64(raw)));
    if (!parsed.success) return null;
    const c = parsed.data;
    if (sort === "criticality" && (typeof c.s !== "number" || ![0, 1, 2].includes(c.s))) return null;
    if (sort === "last_seen" && c.s !== null && (typeof c.s !== "string" || !Number.isFinite(Date.parse(c.s)))) return null;
    return c;
  } catch {
    return null;
  }
}

/** The ORDER BY for a sort: [column, ascending, nullsFirst]. Always ends on id, so the order is total. */
export function sortOrder(sort: RegisterSort): Array<{ column: string; ascending: boolean; nullsFirst?: boolean }> {
  if (sort === "criticality") return [{ column: "criticality_rank", ascending: false }, { column: "label", ascending: true }, { column: "id", ascending: true }];
  if (sort === "last_seen") return [{ column: "last_seen_at", ascending: false, nullsFirst: false }, { column: "id", ascending: true }];
  return [{ column: "label", ascending: true }, { column: "id", ascending: true }];
}

/** The keyset condition for "rows after this cursor", as a PostgREST `.or()` expression. */
export function cursorFilter(sort: RegisterSort, c: Cursor): string {
  const id = c.i;
  const label = quoteValue(c.l);
  if (sort === "criticality") {
    const r = Number(c.s);
    return `criticality_rank.lt.${r},and(criticality_rank.eq.${r},label.gt.${label}),and(criticality_rank.eq.${r},label.eq.${label},id.gt.${id})`;
  }
  if (sort === "last_seen") {
    if (c.s === null) return `and(last_seen_at.is.null,id.gt.${id})`;
    const t = quoteValue(String(c.s));
    return `last_seen_at.lt.${t},last_seen_at.is.null,and(last_seen_at.eq.${t},id.gt.${id})`;
  }
  return `label.gt.${label},and(label.eq.${label},id.gt.${id})`;
}

export const CRITICALITY_RANK: Record<string, number> = { low: 0, normal: 1, high: 2 };

/** The cursor for the row after which the next page starts. */
export function cursorFor(sort: RegisterSort, row: { id: string; label: string; criticality: string; last_seen_at: string | null }): string {
  const s = sort === "criticality" ? CRITICALITY_RANK[row.criticality] ?? 1 : sort === "last_seen" ? row.last_seen_at : null;
  return encodeCursor({ s, l: row.label, i: row.id });
}

/**
 * The internet-facing filter as a PostgREST `.or()` expression over the stored
 * columns, matching effectiveInternetFacing(): fresh derived evidence, else
 * the manual value, else unknown.
 */
export function internetFacingFilter(value: "yes" | "no" | "unknown", now: Date): string {
  const since = new Date(now.getTime() - INTERNET_FACING_EVIDENCE_DAYS * 24 * 60 * 60 * 1000).toISOString();
  const fresh = `and(internet_facing_derived.is.true,internet_facing_derived_at.gte.${quoteValue(since)})`;
  const notFresh = `or(internet_facing_derived.is.null,internet_facing_derived_at.is.null,internet_facing_derived_at.lt.${quoteValue(since)})`;
  if (value === "yes") return `${fresh},internet_facing_manual.is.true`;
  if (value === "no") return `and(internet_facing_manual.is.false,${notFresh})`;
  return `and(internet_facing_manual.is.null,${notFresh})`;
}
