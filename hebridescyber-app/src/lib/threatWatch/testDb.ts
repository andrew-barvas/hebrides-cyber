// Test-only: a small in-memory stand-in for the Supabase client, enough of
// PostgREST's query builder for the Threat Watch runner's reads and writes
// (select/insert/upsert/update/delete, eq/neq/is/in/gte/lt/order/limit/range,
// maybeSingle/single) and the claim_threat_eval_jobs() RPC with migration
// 093's semantics. Unique keys follow the migrations, so a duplicate insert
// fails as Postgres would. Not imported by app code.
import type { SupabaseClient } from "@supabase/supabase-js";

type Row = Record<string, unknown>;
type Filter = (r: Row) => boolean;
type Failure = { table: string; op: string; message: string; code?: string; once?: boolean; /** Let this many matching calls through first: 1 fails the second page. */ after?: number };

/** PostgREST's or=(...) logic tree, enough for col.op.value and and(...) terms. */
function logicFilter(expr: string): Filter {
  const terms: string[] = [];
  let depth = 0;
  let quoted = false;
  let start = 0;
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (ch === '"') quoted = !quoted;
    else if (!quoted && ch === "(") depth++;
    else if (!quoted && ch === ")") depth--;
    else if (!quoted && depth === 0 && ch === ",") {
      terms.push(expr.slice(start, i));
      start = i + 1;
    }
  }
  terms.push(expr.slice(start));
  const parsed = terms.map((t): Filter => {
    if (t.startsWith("and(") && t.endsWith(")")) return andOf(t.slice(4, -1));
    const isNull = /^([a-z_]+)\.is\.null$/.exec(t);
    if (isNull) return (r) => (r[isNull[1]] ?? null) === null;
    const isTrue = /^([a-z_]+)\.is\.true$/.exec(t);
    if (isTrue) return (r) => r[isTrue[1]] === true;
    const m = /^([a-z_]+)\.(eq|lt|lte|gt|gte)\.(.*)$/.exec(t);
    if (!m) throw new Error(`testDb: unsupported filter ${t}`);
    const [, col, op, raw] = m;
    const v = raw.startsWith('"') && raw.endsWith('"') ? raw.slice(1, -1) : raw;
    return (r) => {
      const x = r[col] as string;
      if (x === null || x === undefined) return false;
      return op === "eq" ? x === v : op === "lt" ? x < v : op === "lte" ? x <= v : op === "gt" ? x > v : x >= v;
    };
  });
  return (r) => parsed.some((f) => f(r));
}

/** and(...): every term holds. */
function andOf(expr: string): Filter {
  const terms = expr.split(",").map((t) => logicFilter(t));
  return (r) => terms.every((f) => f(r));
}

/** One selected column: a name, or alias:column->key->key into its JSON. */
function pick(r: Row, column: string): [string, unknown] {
  // A joined row is seeded whole, under its table's name.
  const joined = /^([a-z_]+)(?:!inner)?\(/.exec(column);
  if (joined) return [joined[1], r[joined[1]] ?? null];
  const m = /^([a-z_]+):([a-z_]+)((?:->[A-Za-z_]+)+)$/.exec(column);
  if (!m) return [column, r[column] ?? null];
  let value: unknown = r[m[2]];
  for (const key of m[3].split("->").slice(1)) value = (value as Row | null | undefined)?.[key];
  return [m[1], value ?? null];
}

/** Unique keys per table (besides id). */
const UNIQUE: Record<string, string[][]> = {
  threat_assets: [["owner", "kind", "asset_key"]],
  threat_exposures: [["owner", "threat_id", "asset_id"]],
  threat_owner_summaries: [["owner", "threat_id"]],
  threat_eval_jobs: [["job_key"]],
  threat_watch_runs: [["job"]],
  threat_alerts: [["owner", "threat_id", "asset_id", "verdict_rank"]],
  threat_changes: [["threat_id", "cve_id", "kind", "change_key"]],
  threat_change_alerts: [["change_id", "owner"]],
  webhook_deliveries: [["webhook_id", "event_id"]],
  threat_checklist_progress: [["exposure_id", "item_position"]],
  threat_rechecks: [["scan_job_id"]],
  assets: [["owner", "kind", "asset_key"]],
  account_tags: [["owner", "name"]],
  asset_tags: [["asset_id", "tag_id"]],
  saved_views: [["owner", "created_by", "scope", "name"]],
  pulse_days: [["owner", "day"]],
  threat_follows: [["email", "query"], ["token"]],
  engagement_reminders: [["engagement_id", "about"]],
  client_sites: [["owner", "host"]],
  sign_in_checks: [["session_id"]],
  siem_integrations: [["owner", "name"]],
  oncall_waiting: [["integration_id", "dedup_key"]],
  chat_waiting: [["owner", "channel", "topic"]],
  email_waiting: [["owner", "person", "topic"]],
  api_idempotency_keys: [["owner", "route", "key_hash"]],
};

/** Migration 097's partial unique indexes: one open row per key. */
const ONE_OPEN: Record<string, { key: string; open: (r: Row) => boolean }> = {
  threat_risk_acceptances: { key: "exposure_id", open: (r) => (r.decision ?? null) === null },
  threat_rechecks: { key: "asset_id", open: (r) => r.status === "queued" },
};

const DEFAULTS: Record<string, () => Row> = {
  monitored_targets: () => ({ criticality: "normal", environment: null, paused_at: null }),
  threat_eval_jobs: () => ({ status: "pending", attempts: 0, claimed_by: null, claimed_at: null, finished_at: null, last_error: null }),
  threat_watch_runs: () => ({ last_success_at: null, last_started_at: null, last_error: null }),
  threat_exposures: () => ({ check_error: null, verified_at: null, priority: 0, priority_reason: "" }),
  assets: () => ({ status: "active", criticality: "normal", environment: null, internet_facing_manual: null, internet_facing_derived: null, internet_facing_derived_at: null }),
  saved_views: () => ({ shared: false, is_default: false, updated_at: "2026-12-14T00:00:00.000Z" }),
  threat_exposure_mitigations: () => ({ removed_at: null, removed_by: null }),
  threat_alerts: () => ({ channels_sent: [], attempts: 0, last_error: null, notified_at: null, gave_up_at: null, escalated_first_at: null, escalated_second_at: null }),
  threat_risk_acceptances: () => ({ decision: null, approver: null, decided_at: null, decision_note: null, self_approved: false, expires_at: null, expired_at: null }),
  threat_rechecks: () => ({ status: "queued", scan_id: null, outcome: null, note: null, settled_at: null }),
  webhook_deliveries: () => ({ status: "pending", attempt: 0, response_code: null, error: null, duration_ms: null, claimed_by: null, claimed_at: null, delivered_at: null, redelivered_at: null }),
};

/**
 * For a hand-written fake client: a query that answers these rows, then the
 * empty page readAllRows (pagedRead.ts) stops at. Rows without an id get one.
 */
export function pagedAnswer(rows: Row[] | null, error: { code?: string; message: string } | null = null) {
  let after = false;
  const q = {
    gt: () => ((after = true), q),
    order: () => q,
    limit: () => q,
    then: (resolve: (v: unknown) => unknown, reject?: (e: unknown) => unknown) =>
      Promise.resolve({ data: after ? [] : (rows?.map((r, i) => ({ id: `row-${i}`, ...r })) ?? null), error }).then(resolve, reject),
  };
  return q;
}

export type MemoryDb = {
  client: SupabaseClient;
  tables: Record<string, Row[]>;
  rows: (table: string) => Row[];
  /** Make the next matching call (or every one) fail. */
  fail: (f: Failure) => void;
  /** Writes per table, to assert a re-run wrote nothing. */
  writes: Record<string, number>;
  /** Rows one select may return, whatever it asks for: Supabase's max-rows (1,000 by default), which it applies silently. */
  maxRows: number | null;
  /** The clock claim_threat_eval_jobs() and created_at use. */
  setNow: (iso: string) => void;
  /** Answers for SQL functions that only a real Postgres runs, by name. */
  functions: Record<string, (args: Record<string, unknown>) => unknown>;
};

export function memoryDb(seed: Record<string, Row[]> = {}): MemoryDb {
  const tables: Record<string, Row[]> = {};
  // Every real table read in pages has an id, so a seeded row without one gets it.
  for (const [t, rows] of Object.entries(seed)) tables[t] = rows.map((r, i) => (r.id === undefined && t !== "threat_exposure_events" ? { id: `seed-${String(i).padStart(6, "0")}`, ...r } : { ...r }));
  const failures: Failure[] = [];
  const writes: Record<string, number> = {};
  const functions: MemoryDb["functions"] = {};
  let seq = 0;
  let now = "2026-12-14T00:00:00.000Z";
  // The view over scans (migration 184). Older scans come too; the reader takes the newest.
  const table = (name: string): Row[] => (name === "latest_scans" && !tables[name] ? table("scans") : (tables[name] ??= []));
  // threat_exposure_events.id is a bigint identity: numeric, and only grows.
  const newId = (name: string): string | number => (name === "threat_exposure_events" ? ++seq : `${name}-${++seq}`);

  const failure = (t: string, op: string) => {
    // A view fails when the table under it does.
    const i = failures.findIndex((f) => (f.table === t || (t === "latest_scans" && f.table === "scans")) && (f.op === op || f.op === "*"));
    if (i < 0) return null;
    const f = failures[i];
    if (f.after) {
      f.after--;
      return null;
    }
    if (f.once) failures.splice(i, 1);
    return { message: f.message, code: f.code ?? "XX000" };
  };

  const keyOf = (cols: string[], r: Row) => JSON.stringify(cols.map((c) => r[c] ?? null));
  const conflict = (name: string, r: Row, except?: Row): Row | undefined => {
    for (const cols of [["id"], ...(UNIQUE[name] ?? [])]) {
      if (cols.some((c) => r[c] === undefined)) continue;
      const found = table(name).find((x) => x !== except && keyOf(cols, x) === keyOf(cols, r));
      if (found) return found;
    }
    const partial = ONE_OPEN[name];
    if (partial?.open(r)) return table(name).find((x) => x !== except && partial.open(x) && x[partial.key] === r[partial.key]);
    return undefined;
  };

  const from = (name: string) => {
    let op: "select" | "insert" | "upsert" | "update" | "delete" = "select";
    let values: Row[] = [];
    let patch: Row = {};
    let upsertOpts: { onConflict?: string; ignoreDuplicates?: boolean } = {};
    let returning = false;
    let columns: string[] | null = null;
    const filters: Filter[] = [];
    const order: Array<{ col: string; asc: boolean }> = [];
    let limit: number | null = null;
    let range: [number, number] | null = null;
    let single: "single" | "maybe" | null = null;

    const cmp = (a: unknown, b: unknown) => (a === b ? 0 : a === null || a === undefined ? -1 : b === null || b === undefined ? 1 : (a as string) < (b as string) ? -1 : 1);

    let counting: { count?: string; head?: boolean } = {};
    const execute = (): { data: unknown; error: { message: string; code: string } | null; count?: number } => {
      const err = failure(name, op);
      if (err) return { data: null, error: err };
      const match = (r: Row) => filters.every((f) => f(r));
      let out: Row[] = [];
      if (op === "select") {
        out = table(name).filter(match);
      } else if (op === "insert") {
        for (const v of values) {
          const row = { ...(DEFAULTS[name]?.() ?? {}), created_at: now, ...v, id: v.id ?? newId(name) };
          if (conflict(name, row)) return { data: null, error: { message: `duplicate key value violates unique constraint on ${name}`, code: "23505" } };
          table(name).push(row);
          out.push(row);
        }
      } else if (op === "upsert") {
        const cols = upsertOpts.onConflict ? upsertOpts.onConflict.split(",").map((c) => c.trim()) : ["id"];
        for (const v of values) {
          const existing = table(name).find((x) => keyOf(cols, x) === keyOf(cols, v));
          if (existing) {
            if (upsertOpts.ignoreDuplicates) continue;
            Object.assign(existing, v);
            out.push(existing);
          } else {
            const row = { ...(DEFAULTS[name]?.() ?? {}), created_at: now, ...v, id: v.id ?? newId(name) };
            table(name).push(row);
            out.push(row);
          }
        }
      } else if (op === "update") {
        if (name === "threat_exposure_events") return { data: null, error: { message: "threat_exposure_events is append-only", code: "P0001" } };
        for (const r of table(name).filter(match)) {
          Object.assign(r, patch);
          out.push(r);
        }
      } else {
        const keep = table(name).filter((r) => !match(r));
        out = table(name).filter(match);
        tables[name] = keep;
        // ON DELETE CASCADE from threat_assets.
        if (name === "threat_assets") {
          const gone = new Set(out.map((r) => r.id));
          tables.threat_exposures = table("threat_exposures").filter((e) => !gone.has(e.asset_id));
        }
      }
      if (op !== "select" && out.length > 0) writes[name] = (writes[name] ?? 0) + out.length;
      if (op !== "select" && !returning) return { data: null, error: null };
      if (order.length > 0) out = [...out].sort((a, b) => { for (const o of order) { const c = cmp(a[o.col], b[o.col]); if (c !== 0) return o.asc ? c : -c; } return 0; });
      const matched = out.length;
      if (range) out = out.slice(range[0], range[1] + 1);
      if (limit !== null) out = out.slice(0, limit);
      if (op === "select" && db.maxRows !== null) out = out.slice(0, db.maxRows);
      const project = (r: Row) => (columns ? Object.fromEntries(columns.map((c) => pick(r, c))) : r);
      const copies = out.map((r) => structuredClone(project(r)));
      if (single) {
        if (copies.length > 1) return { data: null, error: { message: "more than one row", code: "PGRST116" } };
        if (copies.length === 0 && single === "single") return { data: null, error: { message: "no rows", code: "PGRST116" } };
        return { data: copies[0] ?? null, error: null };
      }
      return { data: counting.head ? null : copies, error: null, ...(counting.count ? { count: matched } : {}) };
    };

    const b: Record<string, unknown> = {
      select: (cols?: string, o: { count?: string; head?: boolean } = {}) => {
        counting = o;
        if (op !== "select") returning = true;
        columns = cols && cols.trim() !== "*" ? cols.split(",").map((c) => c.trim()) : null;
        return b;
      },
      insert: (v: Row | Row[]) => ((op = "insert"), (values = (Array.isArray(v) ? v : [v]).map((x) => structuredClone(x))), b),
      upsert: (v: Row | Row[], o: typeof upsertOpts = {}) => ((op = "upsert"), (values = (Array.isArray(v) ? v : [v]).map((x) => structuredClone(x))), (upsertOpts = o), b),
      update: (p: Row) => ((op = "update"), (patch = structuredClone(p)), b),
      delete: () => ((op = "delete"), b),
      eq: (c: string, v: unknown) => (filters.push((r) => r[c] === v), b),
      match: (want: Row) => (filters.push((r) => Object.entries(want).every(([c, v]) => r[c] === v)), b),
      neq: (c: string, v: unknown) => (filters.push((r) => r[c] !== v), b),
      like: (c: string, pattern: string) => {
        const re = new RegExp(`^${pattern.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/%/g, ".*").replace(/_/g, ".")}$`);
        filters.push((r) => typeof r[c] === "string" && re.test(r[c] as string));
        return b;
      },
      or: (expr: string) => (filters.push(logicFilter(expr)), b),
      not: (c: string, op: string, v: unknown) => {
        if (op === "in") {
          const out = String(v).replace(/^\(|\)$/g, "").split(",");
          filters.push((r) => (r[c] ?? null) !== null && !out.includes(String(r[c])));
          return b;
        }
        if (op !== "is" || v !== null) throw new Error(`testDb: not(${op}) isn't supported`);
        filters.push((r) => (r[c] ?? null) !== null);
        return b;
      },
      is: (c: string, v: unknown) => (filters.push((r) => (r[c] ?? null) === v), b),
      ilike: (c: string, v: string) => {
        const text = v.replace(/^%|%$/g, "").replace(/\\(.)/g, "$1").toLowerCase();
        if (!v.startsWith("%") || !v.endsWith("%")) throw new Error("testDb: only ilike %text% is supported");
        filters.push((r) => String(r[c] ?? "").toLowerCase().includes(text));
        return b;
      },
      in: (c: string, v: unknown[]) => (filters.push((r) => v.includes(r[c])), b),
      overlaps: (c: string, v: unknown[]) => (filters.push((r) => Array.isArray(r[c]) && (r[c] as unknown[]).some((x) => v.includes(x))), b),
      gte: (c: string, v: string) => (filters.push((r) => r[c] !== null && r[c] !== undefined && (r[c] as string) >= v), b),
      lt: (c: string, v: string) => (filters.push((r) => r[c] !== null && r[c] !== undefined && (r[c] as string) < v), b),
      gt: (c: string, v: string | number) => (filters.push((r) => r[c] !== null && r[c] !== undefined && (r[c] as number) > (v as number)), b),
      lte: (c: string, v: string) => (filters.push((r) => r[c] !== null && r[c] !== undefined && (r[c] as string) <= v), b),
      order: (c: string, o: { ascending?: boolean } = {}) => (order.push({ col: c, asc: o.ascending !== false }), b),
      limit: (n: number) => ((limit = n), b),
      range: (a: number, z: number) => ((range = [a, z]), b),
      single: () => ((single = "single"), Promise.resolve(execute())),
      maybeSingle: () => ((single = "maybe"), Promise.resolve(execute())),
      then: (resolve: (v: unknown) => unknown, reject: (e: unknown) => unknown) => Promise.resolve(execute()).then(resolve, reject),
    };
    return b;
  };

  /** claim_threat_eval_jobs(p_worker, p_limit): migration 093. */
  const rpc = (fn: string, args: { p_worker: string; p_limit: number }) => {
    const err = failure("rpc", fn);
    if (err) return Promise.resolve({ data: null, error: err });
    if (fn === "claim_webhook_deliveries") {
      // Migration 094: due pending rows, and rows left delivering for 10 minutes.
      const stale = new Date(Date.parse(now) - 10 * 60_000).toISOString();
      const claimable = table("webhook_deliveries")
        .filter((d) => (d.status === "pending" && (d.next_attempt_at ?? now) <= now) || (d.status === "delivering" && typeof d.claimed_at === "string" && d.claimed_at < stale))
        .slice(0, Math.max(1, Math.min(200, args.p_limit)));
      for (const d of claimable) Object.assign(d, { status: "delivering", claimed_by: args.p_worker, claimed_at: now });
      return Promise.resolve({ data: claimable.map((d) => structuredClone(d)), error: null });
    }
    if (functions[fn]) return Promise.resolve({ data: structuredClone(functions[fn](args)), error: null });
    if (fn !== "claim_threat_eval_jobs") return Promise.resolve({ data: null, error: { message: `unknown function ${fn}`, code: "42883" } });
    const stale = new Date(Date.parse(now) - 30 * 60_000).toISOString();
    const limit = Math.max(1, Math.min(500, args.p_limit));
    const claimable = table("threat_eval_jobs")
      .filter((j) => j.status === "pending" || (j.status === "running" && typeof j.claimed_at === "string" && j.claimed_at < stale))
      .sort((a, b) => ((a.created_at as string) < (b.created_at as string) ? -1 : (a.created_at as string) > (b.created_at as string) ? 1 : 0))
      .slice(0, limit);
    for (const j of claimable) Object.assign(j, { status: "running", attempts: (j.attempts as number) + 1, claimed_by: args.p_worker, claimed_at: now });
    return Promise.resolve({ data: claimable.map((j) => structuredClone(j)), error: null });
  };

  const db: MemoryDb = {
    client: { from, rpc } as unknown as SupabaseClient,
    tables,
    rows: (name) => table(name),
    fail: (f) => failures.push(f),
    writes,
    maxRows: null,
    functions,
    setNow: (iso) => {
      now = iso;
    },
  };
  return db;
}
