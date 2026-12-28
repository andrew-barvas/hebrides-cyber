// Test seam: a small in-memory stand-in for the Supabase query builder, enough
// for the asset register's store and routes. Filters eq / neq / in / is /
// not-is-null / gt / gte / lt / ilike-prefix, orders, ranges, and does inserts,
// upserts (with onConflict and ignoreDuplicates), updates and deletes.
// `.or()` is recorded, and evaluated only for the register's sort-by-name
// cursor (cursorFilter), so paging ends. Used only by tests.
import type { SupabaseClient } from "@supabase/supabase-js";

type Row = Record<string, unknown>;
type Filter = (row: Row) => boolean;
type DbError = { code?: string; message: string };

export type FakeDb = {
  client: SupabaseClient;
  tables: Record<string, Row[]>;
  /** Make every call on a table fail with this error. */
  failures: Record<string, DbError>;
  /** Every `.or()` expression, per table. */
  ors: Array<{ table: string; expr: string }>;
  calls: Array<{ table: string; op: string }>;
};

let seq = 0;
const nextId = () => `00000000-0000-4000-8000-${String(++seq).padStart(12, "0")}`;

export function createFakeDb(initial: Record<string, Row[]> = {}): FakeDb {
  const tables: Record<string, Row[]> = {};
  for (const [k, v] of Object.entries(initial)) tables[k] = v.map((r) => ({ id: nextId(), ...r }));
  const db: FakeDb = { client: null as unknown as SupabaseClient, tables, failures: {}, ors: [], calls: [] };

  const builder = (table: string) => {
    const filters: Filter[] = [];
    const orders: Array<{ col: string; asc: boolean; nullsFirst: boolean }> = [];
    let range: [number, number] | null = null;
    let limit: number | null = null;
    let op: "select" | "insert" | "upsert" | "update" | "delete" = "select";
    let payload: Row[] = [];
    let patch: Row = {};
    let upsertOpts: { onConflict?: string; ignoreDuplicates?: boolean } = {};
    let returning = false;
    let countMode = false;
    let head = false;
    let single: "single" | "maybe" | null = null;

    const rows = () => (tables[table] ??= []);
    const matches = (r: Row) => filters.every((f) => f(r));

    const run = (): { data: unknown; error: DbError | null; count?: number | null } => {
      db.calls.push({ table, op });
      const failure = db.failures[table];
      if (failure) return { data: null, error: failure };
      let out: Row[] = [];
      if (op === "insert" || op === "upsert") {
        const keys = upsertOpts.onConflict?.split(",").map((s) => s.trim());
        for (const p of payload) {
          const existing = keys ? rows().find((r) => keys.every((k) => r[k] === p[k])) : undefined;
          if (existing) {
            if (op === "insert") return { data: null, error: { code: "23505", message: "duplicate key" } };
            if (!upsertOpts.ignoreDuplicates) Object.assign(existing, p);
            out.push(existing);
          } else {
            const row = { id: p.id ?? nextId(), ...p };
            rows().push(row);
            out.push(row);
          }
        }
      } else if (op === "update") {
        out = rows().filter(matches);
        for (const r of out) Object.assign(r, patch);
      } else if (op === "delete") {
        out = rows().filter(matches);
        tables[table] = rows().filter((r) => !out.includes(r));
      } else {
        out = rows().filter(matches);
      }
      if (op === "select" || returning) {
        out = [...out];
        for (const o of [...orders].reverse()) {
          out.sort((a, b) => {
            const av = a[o.col] as string | number | null;
            const bv = b[o.col] as string | number | null;
            if (av === bv) return 0;
            if (av === null || av === undefined) return o.nullsFirst ? -1 : 1;
            if (bv === null || bv === undefined) return o.nullsFirst ? 1 : -1;
            return (av < bv ? -1 : 1) * (o.asc ? 1 : -1);
          });
        }
        const total = out.length;
        if (range) out = out.slice(range[0], range[1] + 1);
        if (limit !== null) out = out.slice(0, limit);
        const data = head ? null : out.map((r) => ({ ...r }));
        if (single) {
          if (out.length === 0) return single === "single" ? { data: null, error: { code: "PGRST116", message: "no rows" } } : { data: null, error: null };
          return { data: { ...out[0] }, error: null };
        }
        return { data, error: null, count: countMode ? total : null };
      }
      return { data: null, error: null };
    };

    const q = {
      select(_cols?: string, opts?: { count?: string; head?: boolean }) {
        if (op !== "select") returning = true;
        countMode = Boolean(opts?.count);
        head = Boolean(opts?.head);
        return q;
      },
      insert(rowsIn: Row | Row[]) {
        op = "insert";
        payload = Array.isArray(rowsIn) ? rowsIn : [rowsIn];
        return q;
      },
      upsert(rowsIn: Row | Row[], opts: { onConflict?: string; ignoreDuplicates?: boolean } = {}) {
        op = "upsert";
        payload = Array.isArray(rowsIn) ? rowsIn : [rowsIn];
        upsertOpts = opts;
        return q;
      },
      update(p: Row) {
        op = "update";
        patch = p;
        return q;
      },
      delete() {
        op = "delete";
        return q;
      },
      eq(col: string, v: unknown) {
        filters.push((r) => r[col] === v);
        return q;
      },
      neq(col: string, v: unknown) {
        filters.push((r) => r[col] !== v);
        return q;
      },
      in(col: string, vs: unknown[]) {
        filters.push((r) => vs.includes(r[col]));
        return q;
      },
      is(col: string, v: unknown) {
        filters.push((r) => (v === null ? r[col] === null || r[col] === undefined : r[col] === v));
        return q;
      },
      not(col: string, operator: string, v: unknown) {
        if (operator === "in") filters.push((r) => !String(v).includes(`"${String(r[col])}"`));
        if (operator === "is" && v === null) filters.push((r) => r[col] !== null && r[col] !== undefined);
        return q;
      },
      gt(col: string, v: string) {
        filters.push((r) => r[col] !== null && r[col] !== undefined && String(r[col]) > v);
        return q;
      },
      gte(col: string, v: string) {
        filters.push((r) => r[col] !== null && r[col] !== undefined && String(r[col]) >= v);
        return q;
      },
      lt(col: string, v: string) {
        filters.push((r) => r[col] !== null && r[col] !== undefined && String(r[col]) < v);
        return q;
      },
      ilike(col: string, pattern: string) {
        const prefix = pattern.replace(/%$/, "").replace(/\\(.)/g, "$1").toLowerCase();
        filters.push((r) => String(r[col] ?? "").toLowerCase().startsWith(prefix));
        return q;
      },
      or(expr: string) {
        db.ors.push({ table, expr });
        const cursor = /^label\.gt\."([^"]*)",and\(label\.eq\."\1",id\.gt\.([\w-]+)\)$/.exec(expr);
        if (cursor) filters.push((r) => String(r.label) > cursor[1] || (r.label === cursor[1] && String(r.id) > cursor[2]));
        return q;
      },
      order(col: string, opts: { ascending?: boolean; nullsFirst?: boolean } = {}) {
        orders.push({ col, asc: opts.ascending !== false, nullsFirst: opts.nullsFirst ?? opts.ascending === false });
        return q;
      },
      range(from: number, to: number) {
        range = [from, to];
        return q;
      },
      limit(n: number) {
        limit = n;
        return q;
      },
      single() {
        single = "single";
        return q;
      },
      maybeSingle() {
        single = "maybe";
        return q;
      },
      then<T>(resolve: (v: ReturnType<typeof run>) => T, reject?: (e: unknown) => T) {
        try {
          return Promise.resolve(run()).then(resolve, reject);
        } catch (e) {
          return reject ? Promise.resolve(reject(e)) : Promise.reject(e);
        }
      },
    };
    return q;
  };

  db.client = { from: (table: string) => builder(table) } as unknown as SupabaseClient;
  return db;
}
