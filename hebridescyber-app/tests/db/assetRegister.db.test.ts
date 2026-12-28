// The asset register (src/lib/assetRegister/) against a real database through
// a real PostgREST, via supabase-js — the same path production takes. The unit
// tests use an in-memory fake, which can't confirm PostgREST accepts the query
// shapes (the keyset `.or()` cursor, the `seen:` and `by:asset_sources!inner`
// embeds, the upserts' on-conflict targets) or measure the list's speed.
//
// Covers docs/ASSET-REGISTER.md §18 phase 1 acceptance: one asset per source
// row after the back-fill (http/https collapse), an idempotent re-run, a
// register edit mirrored onto monitored_targets and read by Fix First, cursor
// pages that return every asset exactly once, and the list's p95 under 300 ms
// at 10,000 assets.
//
// Needs the PostgREST binary: set POSTGREST_BIN to its path (the db-tests
// workflow downloads the official release). Skipped without it.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";
import { POSTGREST_BIN, startPostgrest, type Postgrest } from "./postgrest";
import { parseRegisterQuery, type RegisterQuery } from "../../src/lib/assetRegister/filters";
import { editAsset, listAssets } from "../../src/lib/assetRegister/service";
import { reconcileOwner } from "../../src/lib/assetRegister/store";
import { loadTargetContexts } from "../../src/lib/estatePriority";

const enabled = DB_TESTS_ENABLED && !!POSTGREST_BIN;

const PORT = 3997; // PostgREST; supabase-js talks to a /rest/v1 proxy on PORT + 1. Files run in parallel, so each needs its own pair
const BIG = "aaaaaaaa-0000-0000-0000-00000000000a"; // 10,000 assets
const SMALL = "bbbbbbbb-0000-0000-0000-00000000000b"; // 237 assets, for exhaustive paging
const SRC = "cccccccc-0000-0000-0000-00000000000c"; // real source rows, for the back-fill
const KINDS = ["web_host", "device", "kit_item"] as const;

const query = (raw: Record<string, string> = {}): RegisterQuery => {
  const parsed = parseRegisterQuery(raw);
  if (!parsed.ok) throw new Error(parsed.error);
  return parsed.query;
};

describe.skipIf(!enabled)("asset register against real PostgREST + Postgres", () => {
  let db: TestDb;
  let postgrest: Postgrest;
  let client: SupabaseClient;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);

  // Seeds `n` web-host assets with a mix of context, statuses, sources and ties.
  async function seedAssets(owner: string, n: number) {
    await q(
      `insert into assets (owner, kind, asset_key, label, criticality, environment, status, status_reason, last_seen_at, internet_facing_derived, internet_facing_derived_at, responsible_name, context_updated_at)
       select $1, 'web_host', 'h' || lpad(i::text, 5, '0') || '.test', 'h' || lpad(i::text, 5, '0') || '.test',
              (array['low','normal','high'])[1 + i % 3],
              (array['production','staging',null,'test'])[1 + i % 4],
              (array['active','active','active','unknown','retired'])[1 + i % 5],
              (array['seen','seen','seen','not_seen_recently',null])[1 + i % 5],
              case when i % 7 = 0 then null else now() - (i % 30) * interval '1 day' end,
              case when i % 2 = 0 then true else null end,
              case when i % 2 = 0 then now() - interval '1 day' else null end,
              case when i % 6 = 0 then 'Ali' else null end,
              case when i % 10 = 0 then now() else null end
       from generate_series(1, $2::int) i`,
      [owner, n]
    );
    await q(
      `insert into asset_sources (asset_id, owner, source, source_id, last_seen_at, removed_at, removed_reason)
       select id, owner, case when right(asset_key, 6) < '5.test' then 'monitored_target' else 'scan_inventory' end, asset_key, last_seen_at,
              case when right(asset_key, 6) = '8.test' then now() else null end,
              case when right(asset_key, 6) = '8.test' then 'deleted' else null end
       from assets where owner = $1`,
      [owner]
    );
  }

  beforeAll(async () => {
    db = await createTestDb();
    for (const [id, email] of [[BIG, "big@x.test"], [SMALL, "small@x.test"], [SRC, "src@x.test"]]) {
      await q("insert into auth.users (id, email) values ($1, $2)", [id, email]);
    }
    await seedAssets(BIG, 10_000);
    await seedAssets(SMALL, 237);
    await q("analyze assets; analyze asset_sources");

    // The back-fill account: an http/https pair for one site, an inventory subdomain, a device and a kit item.
    await q("insert into monitored_targets (owner, target_url, criticality, environment) values ($1, 'https://shop.test', 'high', 'production'), ($1, 'http://shop.test', 'high', 'production')", [SRC]);
    await q("insert into asset_inventory (owner, target_url, hostname, kind) values ($1, 'https://shop.test', 'api.shop.test', 'subdomain'), ($1, 'https://shop.test', 'shop.test', 'domain')", [SRC]);
    await q("insert into agent_devices (owner, name, token_hash, token_prefix, last_seen_at) values ($1, 'Reception PC', repeat('a', 64), 'hcd_aaaaaaaa', now())", [SRC]);
    await q("insert into kit_items (owner, catalogue_id, model, version) values ($1, 'draytek-vigor', '2865', '4.4.5')", [SRC]);

    postgrest = await startPostgrest(db, PORT);
    client = postgrest.client;
  }, 120_000);

  afterAll(async () => {
    postgrest?.stop();
    await db?.drop();
  });

  describe("back-fill and sync", () => {
    it("creates exactly one asset per source row, collapsing http and https", async () => {
      const result = await reconcileOwner(client, SRC, new Date());
      expect(result.ok, result.error).toBe(true);
      expect(result.failedSources).toEqual([]);
      const { rows } = await q("select kind, asset_key, criticality, environment, context_updated_at from assets where owner = $1 order by kind, asset_key", [SRC]);
      expect(rows.map((r) => `${r.kind} ${r.asset_key}`)).toEqual([
        expect.stringMatching(/^device device:/),
        expect.stringMatching(/^kit_item kit:/),
        "web_host api.shop.test",
        "web_host shop.test",
      ]);
      const shop = rows.find((r) => r.asset_key === "shop.test");
      expect(shop).toMatchObject({ criticality: "high", environment: "production", context_updated_at: null });
      const sources = await q("select source, count(*)::int n from asset_sources where owner = $1 group by source order by source", [SRC]);
      expect(sources.rows).toEqual([
        { source: "agent_device", n: 1 },
        { source: "kit_item", n: 1 },
        { source: "monitored_target", n: 2 },
        { source: "scan_inventory", n: 2 },
      ]);
    });

    it("changes nothing on a second run", async () => {
      const before = await q("select (select count(*) from assets where owner = $1)::int a, (select count(*) from asset_sources where owner = $1)::int s, (select count(*) from asset_events where owner = $1)::int e", [SRC]);
      const result = await reconcileOwner(client, SRC, new Date());
      expect(result.ok).toBe(true);
      const after = await q("select (select count(*) from assets where owner = $1)::int a, (select count(*) from asset_sources where owner = $1)::int s, (select count(*) from asset_events where owner = $1)::int e", [SRC]);
      expect(after.rows[0]).toEqual(before.rows[0]);
    });

    it("marks a removed source and a revoked device, and keeps the asset", async () => {
      await q("delete from asset_inventory where owner = $1 and hostname = 'api.shop.test'", [SRC]);
      await q("update agent_devices set revoked_at = now() where owner = $1", [SRC]);
      const result = await reconcileOwner(client, SRC, new Date());
      expect(result.ok).toBe(true);
      const { rows } = await q("select kind, status, status_reason from assets where owner = $1 and kind in ('device') or (owner = $1 and asset_key = 'api.shop.test') order by kind", [SRC]);
      expect(rows).toEqual([
        { kind: "device", status: "unknown", status_reason: "source_removed" },
        { kind: "web_host", status: "unknown", status_reason: "source_removed" },
      ]);
    });

    it("mirrors a register edit onto every monitored target, and Fix First reads it", async () => {
      const { rows } = await q("select id from assets where owner = $1 and asset_key = 'shop.test'", [SRC]);
      const edited = await editAsset(client, { ownerId: SRC, actorId: SRC, id: rows[0].id, role: "owner", edit: { criticality: "low", environment: "staging" }, now: new Date() });
      expect(edited).toEqual({ ok: true, value: { changed: true } });
      const targets = await q("select criticality, environment from monitored_targets where owner = $1", [SRC]);
      expect(targets.rows).toEqual([
        { criticality: "low", environment: "staging" },
        { criticality: "low", environment: "staging" },
      ]);
      const ctx = await loadTargetContexts(client, SRC);
      expect(ctx.complete).toBe(true);
      expect(ctx.contexts.get("shop.test")).toMatchObject({ criticality: "low", environment: "staging" });
      const audit = await q("select action from audit_logs where actor = $1 and action like 'asset.%'", [SRC]);
      expect(audit.rows.map((r) => r.action)).toContain("asset.context_changed");
    });
  });

  describe("list", () => {
    async function pageAll(owner: string, raw: Record<string, string>) {
      const seen: string[] = [];
      let cursor: string | null = null;
      for (let i = 0; i < 50; i++) {
        const result = await listAssets(client, { ownerId: owner, callerId: owner, query: query(cursor ? { ...raw, cursor } : raw), kinds: [...KINDS], now: new Date() });
        if (!result.ok) throw new Error(JSON.stringify(result));
        seen.push(...result.value.assets.map((a) => a.asset_key));
        cursor = result.value.nextCursor;
        if (!cursor) return seen;
      }
      throw new Error("paging did not end");
    }

    it.each(["name", "criticality", "last_seen"])("returns every listed asset exactly once when paging by %s", async (sort) => {
      const keys = await pageAll(SMALL, { sort });
      const { rows } = await q("select asset_key from assets where owner = $1 and status in ('active', 'unknown')", [SMALL]);
      expect(keys).toHaveLength(rows.length);
      expect(new Set(keys)).toEqual(new Set(rows.map((r) => r.asset_key)));
    });

    it("splits websites by whose they are, each in exactly one group", async () => {
      const web = (await q("select asset_key from assets where owner = $1 and kind = 'web_host' and status in ('active', 'unknown') order by asset_key limit 6", [SMALL])).rows.map((r) => r.asset_key as string);
      const [proved, lapsed, ours, theirs, alone, provedButAlone] = web;
      const mark = (key: string, value: string) => q("update assets set ownership_mark = $3 where owner = $1 and asset_key = $2", [SMALL, key, value]);
      await q("insert into verifications (owner, domain, token, verified_at, expires_at) values ($1, $2, 't1', now(), now() + interval '1 day'), ($1, $3, 't2', now() - interval '9 days', now() - interval '1 day'), ($1, $4, 't3', now(), now() + interval '1 day')", [SMALL, proved, lapsed, provedButAlone]);
      await Promise.all([mark(ours, "ours"), mark(theirs, "third_party"), mark(alone, "excluded"), mark(provedButAlone, "excluded")]);
      const listed = async (ownership: string) => (await pageAll(SMALL, { ownership })).sort();
      expect(await listed("confirmed")).toEqual([proved]);
      expect(await listed("ours")).toEqual([lapsed, ours].sort());
      expect(await listed("third_party")).toEqual([theirs]);
      expect(await listed("excluded")).toEqual([alone, provedButAlone].sort());
      const rest = await listed("undecided");
      const all = (await q("select count(*)::int n from assets where owner = $1 and kind = 'web_host' and status in ('active', 'unknown')", [SMALL])).rows[0].n;
      expect(rest).toHaveLength(all - 6);
      expect(rest.filter((k) => web.includes(k))).toEqual([]);
    });

    it("applies the filters as the database would", async () => {
      const truth = async (where: string) => (await q(`select asset_key from assets a where owner = $1 and status in ('active', 'unknown') and ${where}`, [SMALL])).rows.map((r) => r.asset_key).sort();
      const listed = async (raw: Record<string, string>) => (await pageAll(SMALL, raw)).sort();

      expect(await listed({ seen_by: "monitored_target" })).toEqual(await truth("exists (select 1 from asset_sources s where s.asset_id = a.id and s.source = 'monitored_target' and s.removed_at is null)"));
      expect(await listed({ environment: "none" })).toEqual(await truth("environment is null"));
      expect(await listed({ criticality: "high", status: "unknown" })).toEqual((await q("select asset_key from assets where owner = $1 and status = 'unknown' and criticality = 'high'", [SMALL])).rows.map((r) => r.asset_key).sort());
      expect(await listed({ responsible: "unassigned" })).toEqual(await truth("responsible_user is null and responsible_name is null"));
      expect(await listed({ q: "h001" })).toEqual(await truth("label like 'h001%'"));
      expect(await listed({ internet_facing: "yes" })).toEqual(await truth("internet_facing_derived is true"));
    });

    it("lists live sources in seen_by and counts the summary", async () => {
      const result = await listAssets(client, { ownerId: SMALL, callerId: SMALL, query: query({ q: "h0000" }), kinds: [...KINDS], now: new Date() });
      if (!result.ok) throw new Error(JSON.stringify(result));
      const h8 = result.value.assets.find((a) => a.asset_key === "h00008.test");
      expect(h8?.seen_by).toEqual([]); // its only source was removed
      const h1 = result.value.assets.find((a) => a.asset_key === "h00001.test");
      expect(h1?.seen_by).toEqual(["monitored_target"]);
      const counts = await q("select count(*) filter (where status = 'unknown')::int unknown, count(*) filter (where context_updated_at is null)::int nocrit, count(*)::int web from assets where owner = $1 and status <> 'retired'", [SMALL]);
      expect(result.value.summary).toMatchObject({ byKind: { web_host: counts.rows[0].web }, unknown: counts.rows[0].unknown, noCriticality: counts.rows[0].nocrit });
    });

    it("answers a page in under 300 ms at the 95th percentile with 10,000 assets", async () => {
      const shapes: Record<string, string>[] = [{}, { sort: "criticality" }, { sort: "last_seen" }, { seen_by: "scan_inventory" }, { environment: "none", internet_facing: "unknown" }];
      for (const raw of shapes) await listAssets(client, { ownerId: BIG, callerId: BIG, query: query(raw), kinds: [...KINDS], now: new Date() }); // warm
      const times: number[] = [];
      for (let i = 0; i < 8; i++) {
        for (const raw of shapes) {
          const start = performance.now();
          const result = await listAssets(client, { ownerId: BIG, callerId: BIG, query: query(raw), kinds: [...KINDS], now: new Date() });
          times.push(performance.now() - start);
          expect(result.ok).toBe(true);
        }
      }
      times.sort((a, b) => a - b);
      const p95 = times[Math.ceil(times.length * 0.95) - 1];
      console.info(`asset register list at 10,000 assets: p50 ${times[Math.floor(times.length / 2)].toFixed(0)} ms, p95 ${p95.toFixed(0)} ms`);
      expect(p95).toBeLessThan(300);
    }, 60_000);
  });
});
