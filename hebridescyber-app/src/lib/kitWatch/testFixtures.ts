// Test helpers for Kit Watch: a chainable fake Supabase client that records
// every query and answers from a function, and a CVE index built in memory.
import type { SupabaseClient } from "@supabase/supabase-js";
import { createCveIndex, memoryCveIndexStore, type CveMatchRow } from "../cveIndex";
import type { KevIndex } from "../scanners/threatIntel";

export type FakeCall = {
  table: string;
  op: "select" | "insert" | "update" | "upsert" | "delete";
  columns?: string;
  values?: unknown;
  options?: unknown;
  filters: Array<[string, string, unknown]>;
};

export type FakeResult = { data?: unknown; error?: { code?: string; message: string } | null; count?: number | null };

export function fakeSupabase(respond: (call: FakeCall) => FakeResult = () => ({})) {
  const calls: FakeCall[] = [];
  const from = (table: string) => {
    const call: FakeCall = { table, op: "select", filters: [] };
    const run = () => {
      calls.push(call);
      const answer = respond(call);
      // The page after the last row (pagedRead.ts asks for it) is empty; a failure is still a failure.
      if (call.op === "select" && !answer.error && call.filters.some(([kind, column]) => kind === "gt" && column === "id")) return Promise.resolve({ data: [], error: null, count: null });
      return Promise.resolve({ data: null, error: null, count: null, ...answer });
    };
    const filter = (kind: string) => (column: string, value?: unknown, extra?: unknown) => {
      call.filters.push([kind, column, extra === undefined ? value : [value, extra]]);
      return b;
    };
    const b: Record<string, unknown> = {
      select: (columns?: string, options?: unknown) => {
        if (call.op === "select") {
          call.columns = columns;
          if (options) call.options = options;
        }
        return b;
      },
      insert: (values: unknown) => ((call.op = "insert"), (call.values = values), b),
      update: (values: unknown) => ((call.op = "update"), (call.values = values), b),
      upsert: (values: unknown, options?: unknown) => ((call.op = "upsert"), (call.values = values), (call.options = options), b),
      delete: () => ((call.op = "delete"), b),
      eq: filter("eq"),
      neq: filter("neq"),
      is: filter("is"),
      in: filter("in"),
      not: filter("not"),
      gte: filter("gte"),
      gt: filter("gt"),
      lt: filter("lt"),
      order: filter("order"),
      limit: filter("limit"),
      single: run,
      maybeSingle: run,
      then: (resolve: (v: unknown) => unknown, reject: (e: unknown) => unknown) => run().then(resolve, reject),
    };
    return b;
  };
  return { client: { from } as unknown as SupabaseClient, calls };
}

export const has = (call: FakeCall, kind: string, column: string, value?: unknown) =>
  call.filters.some(([k, c, v]) => k === kind && c === column && (value === undefined || JSON.stringify(v) === JSON.stringify(value)));

export const FRESH_INDEX_STATE = {
  backfill_completed_at: "2026-01-01T00:00:00Z",
  last_success_at: "2026-12-01T00:00:00Z",
  last_modified_through: "2026-12-01T00:00:00Z",
  cve_count: 300000,
};

export function criterion(cve: string, part: "a" | "o", vendor: string, product: string, bounds: Partial<CveMatchRow> = {}): CveMatchRow {
  return {
    cve_id: cve,
    part,
    vendor,
    product,
    exact_version: null,
    any_update: false,
    start_including: null,
    start_excluding: null,
    end_including: null,
    end_excluding: null,
    conditional: false,
    criteria: `cpe:2.3:${part}:${vendor}:${product}:*:*:*:*:*:*:*:*`,
    ...bounds,
  };
}

export function memoryStore(matches: CveMatchRow[], state = FRESH_INDEX_STATE) {
  const ids = [...new Set(matches.map((m) => m.cve_id))];
  return memoryCveIndexStore({
    state,
    matches,
    records: ids.map((id) => ({ cve_id: id, cvss_score: 9.8, cvss_version: "3.1", cvss_vector: null, summary: null, published_at: null, last_modified_at: "2026-01-01T00:00:00Z" })),
  });
}

export const memoryIndex = (matches: CveMatchRow[], now = new Date("2026-12-03T00:00:00Z")) => createCveIndex(memoryStore(matches), { now });

export function kevIndex(entries: Array<[string, Partial<{ dateAdded: string; vulnerabilityName: string; ransomware: boolean; vendorProject: string }>]>): KevIndex {
  return new Map(entries.map(([id, e]) => [id, { ransomware: false, dateAdded: "2026-01-10", vulnerabilityName: `${id} flaw`, ...e }]));
}
