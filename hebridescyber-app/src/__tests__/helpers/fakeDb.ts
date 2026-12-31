// A small in-memory stand-in for the Supabase client: real rows, filtered and
// changed the way the calling code asks. It lets a test check what ends up
// stored or returned, not which methods were called. Only what the engagement
// code uses; anything else throws.
type Row = Record<string, unknown>;
type Answer = { data: unknown; error: { code?: string; message: string } | null };

export type FakeDb = {
  tables: Record<string, Row[]>;
  /** Makes the next and every later call on a table fail with this error. */
  failing: Record<string, { code?: string; message: string }>;
  from: (table: string) => Record<string, unknown>;
  /** Stand-ins for database functions, by name. The real ones are tested in tests/db. */
  functions: Record<string, (args: Row) => unknown>;
  rpc: (name: string, args: Row) => Promise<Answer>;
};

/** Postgres's jsonb @>: every key and list entry of `want` is somewhere in `have`. */
function holds(have: unknown, want: unknown): boolean {
  if (Array.isArray(want)) return Array.isArray(have) && want.every((w) => have.some((h) => holds(h, w)));
  if (want && typeof want === "object") return Boolean(have) && typeof have === "object" && !Array.isArray(have) && Object.entries(want).every(([k, v]) => k in (have as Row) && holds((have as Row)[k], v));
  return have === want;
}

/** A column, or a text value inside a json one: "data->>iv". */
function at(r: Row, c: string): unknown {
  const [col, key] = c.split("->>");
  return key ? (r[col] as Row | null | undefined)?.[key] : r[col];
}

let seq = 0;
const newId = () => `00000000-0000-4000-8000-${String(++seq).padStart(12, "0")}`;

/** `defaults` fills what the database would: column defaults for a new row in that table. */
export function fakeDb(tables: Record<string, Row[]> = {}, defaults: Record<string, Row> = {}): FakeDb {
  const db: FakeDb = { tables, failing: {}, from, functions: {}, rpc: async (name, args) => (db.failing[name] ? { data: null, error: db.failing[name] } : { data: db.functions[name](args), error: null }) };

  function from(table: string) {
    const rows = () => (db.tables[table] ??= []);
    const filters: Array<(r: Row) => boolean> = [];
    let op: "select" | "insert" | "update" | "delete" = "select";
    let payload: Row[] = [];
    let conflict: { columns: string[]; ignore: boolean } | null = null;
    let columns: string[] | null = null;
    let limit = Infinity;
    let range: [number, number] | null = null;
    const orders: Array<{ col: string; asc: boolean }> = [];

    const pick = (r: Row): Row => (columns ? Object.fromEntries(columns.map((c) => [c, r[c] ?? null])) : { ...r });
    const matching = () => rows().filter((r) => filters.every((f) => f(r)));

    function run(): Answer {
      if (db.failing[table]) return { data: null, error: db.failing[table] };
      if (op === "insert") {
        const written: Row[] = [];
        for (const p of payload) {
          const existing = conflict && rows().find((r) => conflict!.columns.every((c) => r[c] === p[c] && p[c] != null));
          if (existing) {
            if (!conflict!.ignore) written.push(Object.assign(existing, p));
            continue;
          }
          const row = { id: newId(), created_at: "2026-12-10T00:00:00.000Z", ...defaults[table], ...p };
          rows().push(row);
          written.push(row);
        }
        return { data: written.map(pick), error: null };
      }
      const hit = matching();
      if (op === "update") for (const r of hit) Object.assign(r, payload[0]);
      if (op === "delete") db.tables[table] = rows().filter((r) => !hit.includes(r));
      const sorted = [...hit].sort((a, b) => {
        for (const { col, asc } of orders) {
          const c = String(a[col] ?? "").localeCompare(String(b[col] ?? ""), undefined, { numeric: true });
          if (c) return asc ? c : -c;
        }
        return 0;
      });
      const ranged = range ? sorted.slice(range[0], range[1] + 1) : sorted;
      return { data: ranged.slice(0, limit).map(pick), error: null };
    }
    const one = (required: boolean): Answer => {
      const r = run();
      if (r.error) return r;
      const [first] = r.data as Row[];
      return first || !required ? { data: first ?? null, error: null } : { data: null, error: { code: "PGRST116", message: "no rows" } };
    };

    const q: Record<string, unknown> = {
      select: (cols?: string) => {
        // A joined table, `other(a, b)`, is seeded whole under its name.
        columns = !cols || cols === "*" ? null : cols.replace(/\([^()]*\)/g, "").split(",").map((c) => c.trim());
        // "findings:results->findings" reads as the row's own `findings`.
        columns = columns?.map((c) => c.split(":")[0]) ?? null;
        return q;
      },
      eq: (c: string, v: unknown) => (filters.push((r) => at(r, c) === v), q),
      // Only "starts with": one % at the end and no other wildcard.
      like: (c: string, v: string) => {
        if (!/^[^%_*]*%$/.test(v)) throw new Error(`fakeDb: like(${v}) isn't supported`);
        filters.push((r) => typeof r[c] === "string" && r[c].startsWith(v.slice(0, -1)));
        return q;
      },
      // Only a whole value, with its wildcards escaped.
      ilike: (c: string, v: string) => {
        if (/(^|[^\\])[%_]/.test(v)) throw new Error(`fakeDb: ilike(${v}) isn't supported`);
        const want = v.replace(/\\(.)/g, "$1").toLowerCase();
        filters.push((r) => typeof r[c] === "string" && r[c].toLowerCase() === want);
        return q;
      },
      neq: (c: string, v: unknown) => (filters.push((r) => r[c] !== v), q),
      in: (c: string, v: unknown[]) => (filters.push((r) => v.includes(r[c])), q),
      contains: (c: string, v: unknown) => (filters.push((r) => holds(r[c], v)), q),
      overlaps: (c: string, v: unknown[]) => (filters.push((r) => Array.isArray(r[c]) && (r[c] as unknown[]).some((x) => v.includes(x))), q),
      is: (c: string, v: null) => (filters.push((r) => (at(r, c) ?? null) === v), q),
      // Only "col.is.null" and "col.lt.value" terms.
      or: (terms: string) => {
        const tests = terms.split(",").map((t) => {
          const [, c, how, v] = /^(\w+)\.(is|lt)\.(.+)$/.exec(t) ?? [];
          if (!c || (how === "is" && v !== "null")) throw new Error(`fakeDb: or(${t}) isn't supported`);
          return (r: Row) => (how === "is" ? (r[c] ?? null) === null : r[c] != null && String(r[c]) < v);
        });
        filters.push((r) => tests.some((f) => f(r)));
        return q;
      },
      not: (c: string, how: string, v: unknown) => {
        if (how === "in") {
          const ids = String(v).slice(1, -1).split(",");
          filters.push((r) => !ids.includes(String(r[c])));
          return q;
        }
        if (how === "like" && /^[^%_*]*%$/.test(String(v))) {
          filters.push((r) => typeof r[c] === "string" && !r[c].startsWith(String(v).slice(0, -1)));
          return q;
        }
        if (how !== "is" || v !== null) throw new Error(`fakeDb: not(${how}) isn't supported`);
        filters.push((r) => (r[c] ?? null) !== null);
        return q;
      },
      gte: (c: string, v: string) => (filters.push((r) => r[c] != null && String(r[c]) >= v), q),
      gt: (c: string, v: string) => (filters.push((r) => r[c] != null && String(r[c]) > v), q),
      lte: (c: string, v: string) => (filters.push((r) => r[c] != null && String(r[c]) <= v), q),
      lt: (c: string, v: string) => (filters.push((r) => r[c] != null && String(r[c]) < v), q),
      order: (col: string, o?: { ascending?: boolean }) => (orders.push({ col, asc: o?.ascending !== false }), q),
      limit: (n: number) => ((limit = n), q),
      range: (a: number, b: number) => ((range = [a, b]), q),
      insert: (p: Row | Row[]) => ((op = "insert"), (payload = Array.isArray(p) ? p : [p]), q),
      upsert: (p: Row | Row[], o: { onConflict: string; ignoreDuplicates?: boolean }) => (
        (op = "insert"), (payload = Array.isArray(p) ? p : [p]), (conflict = { columns: o.onConflict.split(","), ignore: o.ignoreDuplicates === true }), q
      ),
      update: (p: Row) => ((op = "update"), (payload = [p]), q),
      delete: () => ((op = "delete"), q),
      maybeSingle: async () => one(false),
      single: async () => one(true),
      then: (ok: (a: Answer) => unknown, bad?: (e: unknown) => unknown) => Promise.resolve().then(run).then(ok, bad),
    };
    return q;
  }
  return db;
}
