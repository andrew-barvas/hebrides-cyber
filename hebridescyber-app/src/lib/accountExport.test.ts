// @vitest-environment node
import { describe, expect, it } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { buildAccountExport, EXCLUDED_TABLES, EXPORTED_TABLES, MAX_SCAN_RESULTS, withoutSecrets } from "./accountExport";
import { STRING_SECRET_TARGETS } from "./secretMigration";

type Row = Record<string, unknown>;
const ANN = "ann";
const BOB = "bob";
const NOW = new Date("2026-12-24T10:00:00Z");

/** Filters, orders and pages rows as PostgREST does, `cap` rows at a time. */
function fakeDb(tables: Record<string, Row[]>, opts: { cap?: number; errors?: Record<string, { code?: string; message: string }> } = {}) {
  const cap = opts.cap ?? 1000;
  const db = {
    from: (table: string) => {
      const filters: ((r: Row) => boolean)[] = [];
      const orders: string[] = [];
      const q = {
        select: () => q,
        eq: (c: string, v: unknown) => (filters.push((r) => r[c] === v), q),
        in: (c: string, vs: unknown[]) => (filters.push((r) => vs.includes(r[c])), q),
        order: (c: string) => (orders.push(c), q),
        range: async (from: number, to: number) => {
          const error = opts.errors?.[table];
          if (error) return { data: null, error };
          expect(orders.length, `${table} must be read in a fixed order`).toBeGreaterThan(0);
          const rows = (tables[table] ?? []).filter((r) => filters.every((f) => f(r)));
          return { data: rows.slice(from, Math.min(to + 1, from + cap)), error: null };
        },
      };
      return q;
    },
  };
  return db as unknown as SupabaseClient;
}

const run = async (db: SupabaseClient, owner = ANN) => {
  const result = await buildAccountExport(db, owner, NOW);
  if (!result.ok) throw new Error(result.error.message);
  return result.export;
};

describe("what is exported", () => {
  it("lists every table once, with a reason for each one left out", () => {
    const both = Object.keys(EXPORTED_TABLES).filter((t) => t in EXCLUDED_TABLES);
    expect(both).toEqual([]);
    for (const [table, reason] of Object.entries(EXCLUDED_TABLES)) expect(reason.length, table).toBeGreaterThan(20);
  });

  it("only follows a parent that is itself exported", () => {
    for (const [table, spec] of Object.entries(EXPORTED_TABLES)) if (spec.parent) expect(EXPORTED_TABLES[spec.parent.table], table).toBeDefined();
  });

  it("drops every column we store encrypted", () => {
    for (const { table, fields } of STRING_SECRET_TARGETS) {
      if (table in EXCLUDED_TABLES) continue;
      const row = Object.fromEntries(fields.map((f) => [f, "s3cret"]));
      expect(withoutSecrets(table, { id: "1", ...row }), table).toEqual({ id: "1" });
    }
  });

  it("drops a column that sounds like a secret even if nobody listed it", () => {
    expect(withoutSecrets("webhooks", { id: "1", name: "CI", url: "https://x.test/T/B/abc", secret: "s", new_api_token: "t" })).toEqual({ id: "1", name: "CI" });
    expect(withoutSecrets("assets", { id: "1", asset_key: "shop.example" })).toEqual({ id: "1", asset_key: "shop.example" });
  });
});

describe("buildAccountExport", () => {
  const tables = {
    users: [{ id: ANN, email: "ann@example.test", is_admin: false }, { id: BOB, email: "bob@example.test" }],
    monitored_targets: [{ id: "m1", owner: ANN, target_url: "https://ann.test" }, { id: "m2", owner: BOB, target_url: "https://bob.test" }],
    teams: [{ id: "t1", owner_id: ANN, name: "Ann's" }, { id: "t2", owner_id: BOB, name: "Bob's" }],
    team_invites: [{ id: "i1", team_id: "t1", email: "x@example.test", token_hash: "h" }, { id: "i2", team_id: "t2", email: "y@example.test", token_hash: "h" }],
  };

  it("holds the account's own rows, including those reached through a parent, and nobody else's", async () => {
    const out = await run(fakeDb(tables));
    expect(out).toMatchObject({ account: ANN, exportedAt: NOW.toISOString() });
    expect(out.data.users).toEqual([{ id: ANN, email: "ann@example.test" }]);
    expect(out.data.monitored_targets).toEqual([tables.monitored_targets[0]]);
    expect(out.data.team_invites).toEqual([{ id: "i1", team_id: "t1", email: "x@example.test" }]);
    expect(JSON.stringify(out)).not.toMatch(/bob/i);
  });

  it("doesn't say whose account a tester or team member was working on", async () => {
    const out = await run(fakeDb({ audit_logs: [{ id: "a1", actor: ANN, owner: BOB, action: "engagement_secret.opened" }] }));
    expect(out.data.audit_logs).toEqual([{ id: "a1", actor: ANN, action: "engagement_secret.opened" }]);
  });

  it("reads past the server's row cap", async () => {
    const many = Array.from({ length: 25 }, (_, i) => ({ id: `m${i}`, owner: ANN }));
    const out = await run(fakeDb({ monitored_targets: many }, { cap: 10 }));
    expect(out.data.monitored_targets).toHaveLength(25);
  });

  it("includes the latest finished scan of each site in full, up to a limit, and says so", async () => {
    const scan = (id: string, url: string, day: string, status = "completed") => ({ id, owner: ANN, target_url: url, status, created_at: `2026-12-${day}T00:00:00Z` });
    const scans = [scan("old", "https://a.test", "01"), scan("new", "https://a.test", "20"), scan("running", "https://a.test", "21", "running"), scan("b", "https://b.test", "02")];
    const out = await run(fakeDb({ scans, scan_results: scans.map((s) => ({ id: `r-${s.id}`, scan_id: s.id })) }));
    expect(out.data.scans).toHaveLength(4);
    expect(out.data.scan_results.map((r) => r.scan_id).sort()).toEqual(["b", "new"]);
    expect(out.notes.join(" ")).toContain("latest finished scan of each site");

    const lots = Array.from({ length: MAX_SCAN_RESULTS + 5 }, (_, i) => scan(`s${i}`, `https://s${i}.test`, "10"));
    const capped = await run(fakeDb({ scans: lots, scan_results: lots.map((s) => ({ id: s.id, scan_id: s.id })) }));
    expect(capped.data.scan_results).toHaveLength(MAX_SCAN_RESULTS);
  });

  it("leaves out a table this database doesn't have yet, and fails on any other error", async () => {
    const missing = await run(fakeDb(tables, { errors: { assets: { code: "42P01", message: "no table" } } }));
    expect(missing.data.assets).toEqual([]);
    const failed = await buildAccountExport(fakeDb(tables, { errors: { assets: { code: "57014", message: "timeout" } } }), ANN, NOW);
    expect(failed).toEqual({ ok: false, error: { code: "57014", message: "assets: timeout" } });
  });
});
