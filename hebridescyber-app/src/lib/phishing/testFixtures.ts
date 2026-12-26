// Test helper for the phishing modules: a chainable fake Supabase client that
// records every query and answers from a function.
import type { SupabaseClient } from "@supabase/supabase-js";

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
      gt: filter("gt"),
      gte: filter("gte"),
      lt: filter("lt"),
      lte: filter("lte"),
      or: filter("or"),
      ilike: filter("ilike"),
      order: filter("order"),
      limit: filter("limit"),
      range: filter("range"),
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
