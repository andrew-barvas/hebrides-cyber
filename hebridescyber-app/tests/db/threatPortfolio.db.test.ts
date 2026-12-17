// @vitest-environment node
// Threat Watch phase 6 against real Postgres: one person, many clients.
//   - three accounts: an MSP, a client whose team it's on as an auditor, and a
//     stranger. The MSP reads the client's rows and can't write them; nobody
//     reads the stranger's;
//   - with POSTGREST_BIN, loadPortfolio() itself over a real PostgREST: the
//     same three accounts, then 50 clients with 10,000 exposures in under a
//     second (acceptance), overdue counts paged past PostgREST's row cap.
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type Actor, type TestDb } from "./harness";
import { POSTGREST_BIN, startPostgrest, type Postgrest } from "./postgrest";
import { buildSnapshot, threatDraftSchema } from "../../src/lib/threatWatch/catalogue";
import { loadPortfolio, loadPortfolioMetrics } from "../../src/lib/threatWatch/portfolio";
import { STARTER_THREATS } from "../../src/lib/threatWatch/starters";

const MSP = "aaaaaaaa-0000-4000-8000-0000000000a1";
const CLIENT = "bbbbbbbb-0000-4000-8000-0000000000b2";
const STRANGER = "cccccccc-0000-4000-8000-0000000000c3";
const asMsp: Actor = { role: "authenticated", uid: MSP };
const asStranger: Actor = { role: "authenticated", uid: STRANGER };

const THREATS = 10;
const ASSETS = 20;
const CLIENTS = 50;
const OVERDUE_PER_CLIENT = 50; // a quarter of each client's 200 exposures

async function seed(db: TestDb) {
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  for (const [id, email] of [[MSP, "msp@pf.test"], [CLIENT, "client@pf.test"], [STRANGER, "stranger@pf.test"]]) await q("insert into auth.users (id, email) values ($1, $2)", [id, email]);
  await q("insert into subscriptions (owner, plan, status) values ($1, 'agency', 'active'), ($2, 'pro', 'active'), ($3, 'pro', 'active')", [MSP, CLIENT, STRANGER]);
  for (const owner of [CLIENT, STRANGER]) await q("insert into teams (name, owner_id) values ('Team', $1)", [owner]);
  await q("insert into team_members (team_id, user_id, role) select id, $2, 'auditor' from teams where owner_id = $1", [CLIENT, MSP]);

  const draft = threatDraftSchema.parse(STARTER_THREATS.find((s) => s.draft.slug === "nemesiis")!.draft);
  for (let i = 0; i < THREATS; i++) {
    const { rows } = await q("insert into threats (slug, name, status, current_version, published_at) values ($1, $1, 'published', 1, now()) returning id", [`threat-${i}`]);
    const snapshot = { ...buildSnapshot(draft, { version: 1, publishedAt: new Date().toISOString() }), slug: `threat-${i}`, name: `Threat ${i}` };
    await q("insert into threat_versions (threat_id, version, snapshot, published_at) values ($1, 1, $2, now() - interval '1 day')", [rows[0].id, JSON.stringify(snapshot)]);
  }
  await fill(db, [CLIENT, STRANGER]);
}

/** ASSETS assets a client, each exposed to every threat, one in four past its deadline, and the summaries to match. */
async function fill(db: TestDb, owners: string[]) {
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  await q("insert into threat_assets (owner, kind, asset_key, label) select o, 'web_host', 'h' || n || '.test', 'h' || n || '.test' from unnest($1::uuid[]) o, generate_series(1, $2::int) n", [owners, ASSETS]);
  await q(
    `insert into threat_exposures (owner, threat_id, asset_id, verdict, confidence, reason, evidence_hash, catalogue_version, status, due_at)
     select a.owner, t.id, a.id, 'exposed', 'high', 'version_in_range', 'h', 1, 'open',
            now() + case when row_number() over (partition by a.owner order by t.id, a.id) % 4 = 0 then interval '-1 day' else interval '5 days' end
     from threat_assets a cross join threats t where a.owner = any($1::uuid[])`,
    [owners],
  );
  await q("insert into threat_owner_summaries (owner, threat_id, exposed) select owner, threat_id, count(*) from threat_exposures where owner = any($1::uuid[]) group by 1, 2", [owners]);
  await q("analyze");
}

describe.skipIf(!DB_TESTS_ENABLED)("the portfolio's rows (real Postgres)", () => {
  let db: TestDb;
  const owners = (actor: Actor, table: string) => asActor(db, actor, async (c) => (await c.query(`select distinct owner from ${table} order by 1`)).rows.map((r) => r.owner));

  beforeAll(async () => {
    db = await createTestDb();
    await seed(db);
  }, 60_000);
  afterAll(async () => {
    await db?.drop();
  });

  it.each(["threat_owner_summaries", "threat_exposures", "threat_assets"])("%s: an auditor reads the client's rows and no stranger's", async (table) => {
    expect(await owners(asMsp, table)).toEqual([CLIENT]);
    expect(await owners(asStranger, table)).toEqual([STRANGER]);
    expect(await owners({ role: "anon" }, table)).toEqual([]);
  });

  it.each(["threat_owner_summaries", "threat_exposures"])("%s: an auditor can't change them", async (table) => {
    await asActor(db, asMsp, async (c) => {
      for (const sql of [`update ${table} set owner = owner`, `delete from ${table}`]) {
        const r = await attempt(c, sql);
        expect(r.ok ? r.rowCount : 0).toBe(0);
      }
    });
    expect(await owners({ role: "service_role" }, table)).toEqual([CLIENT, STRANGER]);
  });
});

const PORT = 3985;

describe.skipIf(!DB_TESTS_ENABLED || !POSTGREST_BIN)("loadPortfolio() against real PostgREST + Postgres", () => {
  let db: TestDb;
  let postgrest: Postgrest;
  let client: SupabaseClient;

  beforeAll(async () => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
    db = await createTestDb();
    await seed(db);
    postgrest = await startPostgrest(db, PORT);
    client = postgrest.client;
  }, 60_000);
  afterAll(async () => {
    vi.unstubAllEnvs();
    postgrest?.stop();
    await db?.drop();
  });

  it("shows each person their own account and the teams they're on, nothing else", async () => {
    const seen = async (caller: string) => (await loadPortfolio(client, caller)).clients.map((c) => c.ownerId).sort();
    expect(await seen(MSP)).toEqual([MSP, CLIENT]);
    expect(await seen(CLIENT)).toEqual([CLIENT]);
    expect(await seen(STRANGER)).toEqual([STRANGER]);

    const portfolio = await loadPortfolio(client, MSP);
    expect(JSON.stringify(portfolio)).not.toMatch(new RegExp(`${STRANGER}|stranger@`));
    expect(portfolio.clients[0]).toMatchObject({ ownerId: CLIENT, label: "client@pf.test", role: "auditor", canAct: false, totals: { exposed: THREATS * ASSETS, overdue: OVERDUE_PER_CLIENT } });

    const metrics = await loadPortfolioMetrics(client, MSP);
    expect(metrics.clients.map((c) => [c.ownerId, c.state, c.metrics?.total]).sort()).toEqual([[MSP, "ok", 0], [CLIENT, "ok", THREATS * ASSETS]]);
  });

  it("loads 50 clients in under a second", async () => {
    const ids = Array.from({ length: CLIENTS - 1 }, (_, i) => `dddddddd-0000-4000-8000-${String(i).padStart(12, "0")}`);
    const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
    await q("insert into auth.users (id, email) select o, o || '@pf.test' from unnest($1::uuid[]) o", [ids]);
    await q("insert into subscriptions (owner, plan, status) select o, 'pro', 'active' from unnest($1::uuid[]) o", [ids]);
    await q("insert into teams (name, owner_id) select 'Team', o from unnest($1::uuid[]) o", [ids]);
    await q("insert into team_members (team_id, user_id, role) select id, $2, 'auditor' from teams where owner_id = any($1::uuid[])", [ids, MSP]);
    await fill(db, ids);

    const started = performance.now();
    const portfolio = await loadPortfolio(client, MSP);
    const ms = performance.now() - started;
    const clients = portfolio.clients.filter((c) => !c.own);
    expect(clients).toHaveLength(CLIENTS);
    // 2,500 overdue rows: PostgREST's answers stop at 1,000, so this is paged.
    expect(clients.every((c) => c.totals?.overdue === OVERDUE_PER_CLIENT && c.totals.exposed === THREATS * ASSETS)).toBe(true);
    console.info(`[portfolio] ${CLIENTS} clients, ${CLIENTS * THREATS * ASSETS} exposures: ${Math.round(ms)} ms`);
    expect(ms).toBeLessThan(1000);
  }, 60_000);
});
