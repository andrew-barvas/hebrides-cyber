// @vitest-environment node
// The data export (src/lib/accountExport.ts) against real Postgres and
// PostgREST: every table that holds an account's data is either exported or
// left out for a stated reason, the reads work, and one account's file never
// holds another's rows.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";
import { POSTGREST_BIN, startPostgrest, type Postgrest } from "./postgrest";
import { buildAccountExport, EXCLUDED_TABLES, EXPORTED_TABLES } from "@/lib/accountExport";

const PORT = 3987; // PostgREST; the /rest/v1 proxy is on PORT + 1
const ANN = "aaaaaaaa-0000-0000-0000-0000000000a7";
const BOB = "bbbbbbbb-0000-0000-0000-0000000000a7";

describe.skipIf(!DB_TESTS_ENABLED)("account export (real Postgres)", () => {
  let db: TestDb;
  beforeAll(async () => {
    db = await createTestDb();
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("decides about every table that holds an account's data", async () => {
    // Linked to a user, or to a table that is, however far down.
    const { rows } = await db.pool.query(
      `with recursive links as (
         select distinct conrelid as child, confrelid as parent from pg_constraint where contype = 'f' and connamespace = 'public'::regnamespace
       ), held as (
         select 'auth.users'::regclass::oid as t
         union select attrelid from pg_attribute a join pg_class c on c.oid = a.attrelid
           where c.relnamespace = 'public'::regnamespace and c.relkind in ('r', 'p') and a.attname = 'owner' and not a.attisdropped
         union select l.child from links l join held h on l.parent = h.t
       )
       select c.relname from held join pg_class c on c.oid = held.t where c.relnamespace = 'public'::regnamespace order by 1`,
    );
    const known = { ...EXPORTED_TABLES, ...EXCLUDED_TABLES };
    expect(rows.map((r) => r.relname).filter((t: string) => !(t in known)), "Add the table to EXPORTED_TABLES, or to EXCLUDED_TABLES with a reason").toEqual([]);
  });

  it("names only tables and columns that exist", async () => {
    const { rows } = await db.pool.query("select table_name || '.' || column_name as c from information_schema.columns where table_schema = 'public'");
    const columns = new Set(rows.map((r) => r.c));
    const named = Object.entries(EXPORTED_TABLES).flatMap(([t, s]) => [...(s.parent ? [s.parent.column] : [s.owner ?? "owner"]), ...(s.order ?? ["id"]), ...(s.omit ?? [])].map((c) => `${t}.${c}`));
    expect(named.filter((c) => !columns.has(c))).toEqual([]);
  });

  describe.skipIf(!POSTGREST_BIN)("through PostgREST", () => {
    let api: Postgrest;
    beforeAll(async () => {
      const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
      for (const [id, name] of [[ANN, "ann"], [BOB, "bob"]]) {
        await q("insert into auth.users (id, email) values ($1, $2)", [id, `${name}@example.test`]);
        await q("insert into monitored_targets (owner, target_url) values ($1, $2)", [id, `https://${name}.test`]);
        const scan = await q("insert into scans (owner, target_url, status) values ($1, $2, 'completed') returning id", [id, `https://${name}.test`]);
        await q("insert into scan_results (scan_id, results) values ($1, $2)", [scan.rows[0].id, JSON.stringify({ findings: [name] })]);
        const team = await q("insert into teams (owner_id, name) values ($1, $2) returning id", [id, `${name} team`]);
        await q("insert into api_keys (owner, name, key_hash, key_prefix) values ($1, 'k', $2, 'hc_live_x')", [id, `hash-of-${name}`]);
        await q("insert into team_members (team_id, user_id) values ($1, $2)", [team.rows[0].id, id]);
      }
      api = await startPostgrest(db, PORT);
    }, 60_000);
    afterAll(() => {
      api?.stop();
    });

    it("reads every table, and holds only the caller's rows", async () => {
      for (const [id, mine, other] of [[ANN, "ann", "bob"], [BOB, "bob", "ann"]]) {
        const result = await buildAccountExport(api.client, id);
        if (!result.ok) throw new Error(result.error.message);
        const { data } = result.export;
        for (const table of ["users", "monitored_targets", "scans", "scan_results", "teams", "team_members", "api_keys"]) expect(data[table], table).toHaveLength(1);
        const text = JSON.stringify(result.export);
        expect(text).toContain(`${mine}.test`);
        expect(text).not.toContain(`${other}.test`);
        expect(text).not.toContain(`${other}@example.test`);
        expect(text).not.toContain("hash-of-");
      }
    });
  });
});
