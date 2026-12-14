// @vitest-environment node
// Threat Watch phase 2 against real Postgres (migrations 092, 093):
//   - RLS on the exposure tables: the account and its team read, nobody
//     writes from a client, history is append-only, the queue and the
//     watermark are service-role only, and the claim function isn't callable
//     by signed-in users;
//   - claim_threat_eval_jobs(): SKIP LOCKED, the 30-minute reclaim;
//   - the board's reads at 500 assets take under 200 ms (acceptance);
//   - with POSTGREST_BIN, the engine run end to end through supabase-js and a
//     real PostgREST (upserts on composite keys, the claim RPC, the cursor's
//     or() filter, the dry run's range()), re-run as a no-op.
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type Actor, type TestDb } from "./harness";
import { POSTGREST_BIN, startPostgrest, type Postgrest } from "./postgrest";
import { buildSnapshot, threatDraftSchema } from "../../src/lib/threatWatch/catalogue";
import { STARTER_THREATS } from "../../src/lib/threatWatch/starters";
import { runThreatWatch } from "../../src/lib/threatWatch/runner";
import { loadExposurePage } from "../../src/lib/threatWatch/exposures";
import { loadBoard } from "../../src/lib/threatWatch/board";
import { dryRunCounts } from "../../src/lib/threatWatch/dryRun";

const A = "aaaaaaaa-0000-0000-0000-0000000000a1"; // account A (Pro)
const B = "bbbbbbbb-0000-0000-0000-0000000000b2"; // account B
const M = "cccccccc-0000-0000-0000-0000000000c3"; // member of A's team
const THREAT = "dddddddd-0000-4000-8000-0000000000d4";
const asA: Actor = { role: "authenticated", uid: A };
const asB: Actor = { role: "authenticated", uid: B };
const asM: Actor = { role: "authenticated", uid: M };
const anon: Actor = { role: "anon" };
const service: Actor = { role: "service_role" };

const READABLE = ["threat_assets", "threat_exposures", "threat_exposure_events", "threat_owner_summaries"];
const SERVICE_ONLY = ["threat_eval_jobs", "threat_watch_runs"];
const ASSETS = 500;

const nemesiis = () => threatDraftSchema.parse(STARTER_THREATS.find((s) => s.draft.slug === "nemesiis")!.draft);

async function seedUsers(db: TestDb) {
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  for (const [id, email] of [[A, "a@tw.test"], [B, "b@tw.test"], [M, "m@tw.test"]]) await q("insert into auth.users (id, email) values ($1, $2)", [id, email]);
  await q("insert into subscriptions (owner, plan, status) values ($1, 'pro', 'active'), ($2, 'basic', 'active')", [A, B]);
  await q("insert into teams (id, name, owner_id) values ('eeeeeeee-0000-0000-0000-0000000000e5', 'A team', $1)", [A]);
  await q("insert into team_members (team_id, user_id) values ('eeeeeeee-0000-0000-0000-0000000000e5', $1)", [M]);
  const snapshot = buildSnapshot(nemesiis(), { version: 1, publishedAt: new Date().toISOString() });
  await q("insert into threats (id, slug, name, status, current_version, published_at) values ($1, 'nemesiis', 'NemesIIS', 'published', 1, now())", [THREAT]);
  await q("insert into threat_versions (threat_id, version, snapshot, published_at) values ($1, 1, $2, now() - interval '1 day')", [THREAT, JSON.stringify(snapshot)]);
}

describe.skipIf(!DB_TESTS_ENABLED)("Threat Watch exposure tables (real Postgres)", () => {
  let db: TestDb;
  const count = (actor: Actor, sql: string, params: unknown[] = []) => asActor(db, actor, async (c) => (await c.query(sql, params)).rowCount ?? 0);

  beforeAll(async () => {
    db = await createTestDb();
    await seedUsers(db);
    const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
    for (const owner of [A, B]) {
      const asset = await q("insert into threat_assets (owner, kind, asset_key, label) values ($1, 'web_host', $2, $2) returning id", [owner, `${owner.slice(0, 4)}.test`]);
      const ex = await q(
        "insert into threat_exposures (owner, threat_id, asset_id, verdict, confidence, reason, evidence_hash, catalogue_version, status) values ($1, $2, $3, 'possibly_exposed', 'low', 'version_unknown', 'h', 1, 'open') returning id",
        [owner, THREAT, asset.rows[0].id],
      );
      await q("insert into threat_exposure_events (exposure_id, owner, kind, to_value) values ($1, $2, 'opened', 'open')", [ex.rows[0].id, owner]);
      await q("insert into threat_owner_summaries (owner, threat_id, possibly) values ($1, $2, 1)", [owner, THREAT]);
    }
    await q("insert into threat_eval_jobs (kind, owner, job_key) values ('owner', $1, 'owner|a')", [A]);
    await q("insert into threat_watch_runs (job, last_success_at) values ('engine', now())");
  }, 60_000);

  afterAll(async () => {
    await db?.drop();
  });

  it.each(READABLE)("%s: the account and its team read their rows, nobody else does", async (table) => {
    for (const actor of [asA, asM]) {
      const owners = await asActor(db, actor, async (c) => (await c.query(`select distinct owner from ${table}`)).rows.map((r) => r.owner));
      expect(owners).toEqual([A]);
    }
    expect(await asActor(db, asB, async (c) => (await c.query(`select distinct owner from ${table}`)).rows.map((r) => r.owner))).toEqual([B]);
    expect(await count(anon, `select 1 from ${table}`)).toBe(0);
    expect(await count(service, `select 1 from ${table}`)).toBe(2);
  });

  it.each(READABLE)("%s: no client writes", async (table) => {
    for (const actor of [asA, asM, anon]) {
      await asActor(db, actor, async (c) => {
        const upd = await attempt(c, `update ${table} set owner = owner`);
        expect(upd.ok ? upd.rowCount : 0).toBe(0);
        const del = await attempt(c, `delete from ${table}`);
        expect(del.ok ? del.rowCount : 0).toBe(0);
      });
    }
    const ins = await asActor(db, asA, (c) => attempt(c, "insert into threat_assets (owner, kind, asset_key, label) values ($1, 'web_host', 'forged.test', 'x')", [A]));
    expect([ins.ok, ins.code]).toEqual([false, "42501"]);
    const forged = await asActor(db, asA, (c) => attempt(c, "insert into threat_owner_summaries (owner, threat_id, exposed) values ($1, $2, 0)", [A, THREAT]));
    expect(forged.ok).toBe(false);
  });

  it("keeps exposure history append-only, even for the service role", async () => {
    const r = await asActor(db, service, (c) => attempt(c, "update threat_exposure_events set kind = 'closed'"));
    expect(r.ok).toBe(false);
  });

  it.each(SERVICE_ONLY)("%s is service-role only", async (table) => {
    for (const actor of [asA, asM, anon]) expect(await count(actor, `select 1 from ${table}`)).toBe(0);
    expect(await count(service, `select 1 from ${table}`)).toBeGreaterThan(0);
    const ins = await asActor(db, asA, (c) => attempt(c, "insert into threat_eval_jobs (kind, owner, job_key) values ('owner', $1, 'forged')", [A]));
    expect(ins.ok).toBe(false);
  });

  it("doesn't let signed-in users or anon claim jobs", async () => {
    for (const actor of [asA, anon]) {
      const r = await asActor(db, actor, (c) => attempt(c, "select * from claim_threat_eval_jobs('x', 10)"));
      expect([r.ok, r.code]).toEqual([false, "42501"]);
    }
  });

  it("claims each job once, and a stuck one again after 30 minutes", async () => {
    const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
    await q("insert into threat_eval_jobs (kind, owner, job_key) values ('owner', $1, 'owner|b')", [B]);
    const first = await q("select * from claim_threat_eval_jobs('w1', 10)");
    expect(first.rows.map((r) => r.job_key).sort()).toEqual(["owner|a", "owner|b"]);
    expect(first.rows.every((r) => r.status === "running" && r.attempts === 1 && r.claimed_by === "w1")).toBe(true);
    expect((await q("select * from claim_threat_eval_jobs('w2', 10)")).rowCount).toBe(0);
    await q("update threat_eval_jobs set claimed_at = now() - interval '31 minutes' where job_key = 'owner|b'");
    const again = await q("select * from claim_threat_eval_jobs('w3', 10)");
    expect(again.rows.map((r) => [r.job_key, r.attempts])).toEqual([["owner|b", 2]]);
  });

  it("collapses a double enqueue and enforces the job shape", async () => {
    const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
    await expect(q("insert into threat_eval_jobs (kind, owner, job_key) values ('owner', $1, 'owner|a')", [A])).rejects.toThrow(/duplicate key/);
    await expect(q("insert into threat_eval_jobs (kind, job_key) values ('owner', 'no-owner')")).rejects.toThrow(/threat_eval_jobs_shape/);
    await expect(q("insert into threat_eval_jobs (kind, threat_id, job_key) values ('threat_version', $1, 'no-version')", [THREAT])).rejects.toThrow(/threat_eval_jobs_shape/);
    await expect(q("insert into threat_exposures (owner, threat_id, asset_id, verdict, confidence, reason, evidence_hash, catalogue_version) select owner, $1, id, 'safe', 'low', 'x_y', 'h', 1 from threat_assets limit 1", [THREAT])).rejects.toThrow(/verdict_check/);
  });

  it("removes an asset's exposures with it", async () => {
    await asActor(db, service, async (c) => {
      await c.query("delete from threat_assets where owner = $1", [B]);
      expect((await c.query("select 1 from threat_exposures where owner = $1", [B])).rowCount).toBe(0);
    });
  });

  it(`reads the board and one threat's page in under 200 ms at ${ASSETS} assets`, async () => {
    const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
    await q(
      `insert into threat_assets (owner, kind, asset_key, label)
       select $1, 'device', 'device:' || g, 'PC ' || g from generate_series(1, ${ASSETS}) g`,
      [A],
    );
    await q(
      `insert into threat_exposures (owner, threat_id, asset_id, verdict, confidence, reason, evidence, evidence_hash, catalogue_version, status, last_changed_at)
       select $1, $2, a.id, 'exposed', 'high', 'kb_missing', '{"source":"device_agent","observed":{"product":"Exchange"}}'::jsonb, md5(a.id::text), 1, 'open', now() - (random() * interval '30 days')
       from threat_assets a where a.owner = $1 and a.kind = 'device'`,
      [A, THREAT],
    );
    await q("analyze threat_exposures");
    await q("analyze threat_assets");

    const time = async (actor: Actor, sql: string, params: unknown[]) => {
      const runs: number[] = [];
      for (let i = 0; i < 5; i++) {
        const t = performance.now();
        await asActor(db, actor, (c) => c.query(sql, params));
        runs.push(performance.now() - t);
      }
      return Math.min(...runs.slice(1)); // the first warms the cache
    };
    const board = await time(asA, "select threat_id, exposed, possibly, not_seen, error, fixed, check_failed from threat_owner_summaries where owner = $1 and threat_id = any($2)", [A, [THREAT]]);
    const page = await time(
      asA,
      "select id, asset_id, verdict, confidence, reason, evidence, status, check_error, first_seen_at, last_checked_at, last_changed_at from threat_exposures where owner = $1 and threat_id = $2 order by last_changed_at desc, id desc limit 51",
      [A, THREAT],
    );
    const nextPage = await time(
      asA,
      "select id from threat_exposures where owner = $1 and threat_id = $2 and (last_changed_at < now() - interval '15 days' or (last_changed_at = now() - interval '15 days' and id < $3)) order by last_changed_at desc, id desc limit 51",
      [A, THREAT, "ffffffff-ffff-4fff-8fff-ffffffffffff"],
    );
    // Team members read through caller_can_view_owner(): the same budget.
    const asMember = await time(asM, "select id from threat_exposures where owner = $1 and threat_id = $2 order by last_changed_at desc, id desc limit 51", [A, THREAT]);
    for (const ms of [board, page, nextPage, asMember]) expect(ms).toBeLessThan(200);
    expect(await count(asA, "select 1 from threat_exposures where owner = $1", [A])).toBe(ASSETS + 1);
  });
});

const PORT = 3995;
const enabled = DB_TESTS_ENABLED && !!POSTGREST_BIN;

describe.skipIf(!enabled)("the Threat Watch engine against real PostgREST + Postgres", () => {
  let db: TestDb;
  let postgrest: Postgrest;
  let client: SupabaseClient;

  beforeAll(async () => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
    db = await createTestDb();
    await seedUsers(db);
    const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
    const results = {
      fingerprint: { status: "checked", technologies: [{ name: "IIS", version: null, category: "web-server", confidence: "high", source: "header" }], riskySoftware: [] },
      extended: { nmap: { status: "completed", ports: [{ port: 443, protocol: "tcp", state: "open", service: "https", product: "Microsoft IIS httpd", productVersion: "10.0" }] } },
    };
    for (let i = 0; i < 60; i++) {
      const scan = await q("insert into scans (owner, target_url, status, created_at, completed_at) values ($1, $2, 'completed', now() - interval '1 hour', now() - interval '1 hour') returning id", [A, `https://site${i}.a.test`]);
      await q("insert into scan_results (scan_id, results) values ($1, $2)", [scan.rows[0].id, JSON.stringify(results)]);
    }
    postgrest = await startPostgrest(db, PORT);
    client = postgrest.client;
  }, 60_000);

  afterAll(async () => {
    vi.unstubAllEnvs();
    postgrest?.stop();
    await db?.drop();
  });

  it("evaluates, writes, and re-runs as a no-op", async () => {
    const first = await runThreatWatch(client, { worker: "db-test" });
    expect(first.errors).toEqual([]);
    const { rows } = await db.pool.query("select verdict, confidence, reason, status from threat_exposures where owner = $1", [A]);
    expect(rows).toHaveLength(120); // 60 websites and 60 services
    expect(rows.filter((r) => r.reason === "version_unknown").every((r) => r.verdict === "possibly_exposed" && r.confidence === "low" && r.status === "open")).toBe(true);
    const events = (await db.pool.query("select count(*)::int n from threat_exposure_events")).rows[0].n;
    const summary = (await db.pool.query("select possibly from threat_owner_summaries where owner = $1", [A])).rows[0];
    expect(summary.possibly).toBe(120);

    const again = await runThreatWatch(client, { worker: "db-test", now: new Date(Date.now() + 60_000) });
    expect(again.errors).toEqual([]);
    expect((await db.pool.query("select count(*)::int n from threat_exposure_events")).rows[0].n).toBe(events);
    expect((await db.pool.query("select count(*)::int n from threat_eval_jobs where status <> 'done'")).rows[0].n).toBe(0);
  });

  it("pages the detail rows through the cursor without repeats, quickly", async () => {
    const seen = new Set<string>();
    let cursor: string | null = null;
    const times: number[] = [];
    do {
      const t = performance.now();
      const page = await loadExposurePage(client, A, THREAT, { cursor, limit: 50 });
      times.push(performance.now() - t);
      if (!page.ok) throw new Error(page.error);
      for (const e of page.exposures) {
        expect(seen.has(e.id)).toBe(false);
        seen.add(e.id);
      }
      cursor = page.nextCursor;
    } while (cursor);
    expect(seen.size).toBe(120);
    expect(Math.min(...times)).toBeLessThan(200);
  });

  it("shows the caller's counts on the board", async () => {
    const t = performance.now();
    const board = await loadBoard(client, A);
    expect(performance.now() - t).toBeLessThan(1000); // includes a cold PostgREST schema cache
    expect(board.ok && board.threats[0].yourStatus).toMatchObject({ possibly: 120, exposed: 0 });
  });

  it("dry-runs a draft over the stored assets", async () => {
    const r = await dryRunCounts(client, { rules: nemesiis().rules });
    expect(r).toMatchObject({ ok: true, counts: { possiblyExposed: 120, accounts: 1 } });
  });
});
