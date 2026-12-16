// @vitest-environment node
// Threat Watch phase 7a against real Postgres (migration 100):
//   - RLS: tags, mitigations and shared views are read by the account and its
//     team; a personal view by its maker only; none is written by a client;
//   - the limits on tags hold whoever writes;
//   - every filter gives the same rows on the page, in a saved view and
//     through the API, and matches a plain reading of the rows;
//   - 5,000 exposures list in under 300 ms;
//   - a bulk action on 100 rows writes 100 audit rows.
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { createMocks } from "node-mocks-http";
import type { NextApiRequest, NextApiResponse } from "next";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type Actor, type TestDb } from "./harness";
import { POSTGREST_BIN, startPostgrest, type Postgrest } from "./postgrest";

const { holder } = vi.hoisted(() => ({ holder: { client: null as unknown, caller: null as unknown } }));
// Only who is asking, and the API's rate limit, are faked: the routes, the library and the SQL are real.
vi.mock("@/lib/rateLimit", () => ({ checkRateLimit: async () => ({ allowed: true, retryAfterSeconds: 0 }) }));
vi.mock("@/lib/apiAuth", () => ({
  authenticateApiRequest: async () => holder.caller,
  authenticateApiScope: async () => ({ ok: true, caller: holder.caller }),
  supabaseAdmin: new Proxy({}, { get: (_t, p) => (holder.client as Record<string | symbol, unknown>)[p] }),
}));

import { createTag, setAssetTag } from "../../src/lib/assetRegister/tags";
import { runBulk } from "../../src/lib/threatWatch/bulk";
import { countExposures, loadExposureGroups, loadExposureList } from "../../src/lib/threatWatch/exposureList";
import { EXPOSURE_GROUPS, EXPOSURE_SORTS, filtersToParams, STARTER_VIEWS, type ExposureFilterSet, type ExposureSort } from "../../src/lib/threatWatch/filters";
import { createView, deleteView, listViews } from "../../src/lib/threatWatch/views";
import listRoute from "../../src/pages/api/threats/exposures/index";
import apiRoute from "../../src/pages/api/v1/threats/exposures/index";

const A = "aaaaaaaa-0000-4000-8000-0000000000a1"; // account A
const B = "bbbbbbbb-0000-4000-8000-0000000000b2"; // account B
const M = "cccccccc-0000-4000-8000-0000000000c3"; // member of A's team
const asA: Actor = { role: "authenticated", uid: A };
const asB: Actor = { role: "authenticated", uid: B };
const asM: Actor = { role: "authenticated", uid: M };
const anon: Actor = { role: "anon" };

async function seedPeople(db: TestDb) {
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  for (const [id, email] of [[A, "a@tv.test"], [B, "b@tv.test"], [M, "m@tv.test"]]) await q("insert into auth.users (id, email) values ($1, $2)", [id, email]);
  await q("insert into teams (id, name, owner_id) values ('eeeeeeee-0000-4000-8000-0000000000e5', 'A team', $1)", [A]);
  await q("insert into team_members (team_id, user_id, role) values ('eeeeeeee-0000-4000-8000-0000000000e5', $1, 'developer')", [M]);
}

const VIEW = "insert into saved_views (owner, created_by, scope, name, shared, sort) values ($1, $2, 'threat_exposures', $3, $4, 'priority')";

describe.skipIf(!DB_TESTS_ENABLED)("Threat Watch views, tags and mitigations (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  const viewNames = (actor: Actor) => asActor(db, actor, async (c) => (await c.query("select name from saved_views order by name")).rows.map((r) => r.name));

  beforeAll(async () => {
    db = await createTestDb();
    await seedPeople(db);
    await q(VIEW, [A, A, "A's own", false]);
    await q(VIEW, [A, A, "A's shared", true]);
    await q(VIEW, [A, M, "M's own", false]);
    await q(VIEW, [B, B, "B's shared", true]);
  }, 60_000);
  afterAll(async () => {
    await db?.drop();
  });

  it("hides a personal view from teammates, the account owner included", async () => {
    expect(await viewNames(asA)).toEqual(["A's own", "A's shared"]);
    expect(await viewNames(asM)).toEqual(["A's shared", "M's own"]);
    expect(await viewNames(asB)).toEqual(["B's shared"]);
    expect(await viewNames(anon)).toEqual([]);
  });

  it("no client makes, changes, shares or deletes one", async () => {
    for (const actor of [asA, asM, anon]) {
      await asActor(db, actor, async (c) => {
        expect((await attempt(c, VIEW, [A, A, "Forged", true])).ok).toBe(false);
        const upd = await attempt(c, "update saved_views set shared = true");
        expect(upd.ok ? upd.rowCount : 0).toBe(0);
        const del = await attempt(c, "delete from saved_views");
        expect(del.ok ? del.rowCount : 0).toBe(0);
      });
    }
  });

  it("a deleted login leaves its shared views and hides its personal ones", async () => {
    const gone = "dddddddd-0000-4000-8000-0000000000d4";
    await q("insert into auth.users (id, email) values ($1, 'gone@tv.test')", [gone]);
    await q(VIEW, [A, gone, "Left behind", true]);
    await q(VIEW, [A, gone, "Private", false]);
    await q("delete from auth.users where id = $1", [gone]);
    expect(await viewNames(asA)).toEqual(["A's own", "A's shared", "Left behind"]);
    await q("delete from saved_views where created_by is null");
  });

  it("holds one name and one default a person, and a bounded set of filters", async () => {
    await expect(q(VIEW, [A, A, "a's OWN", false])).rejects.toThrow(/saved_views_name_idx/);
    await q(VIEW, [A, M, "A's own", false]);
    await q("update saved_views set is_default = true where name = 'M''s own'");
    await expect(q("update saved_views set is_default = true where created_by = $1", [M])).rejects.toThrow(/saved_views_one_default_idx/);
    await expect(q("update saved_views set filters = '[]' where owner = $1", [A])).rejects.toThrow(/saved_views_filters/);
    await expect(q("update saved_views set filters = jsonb_build_object('q', repeat('x', 5000)) where owner = $1", [A])).rejects.toThrow(/saved_views_filters/);
    await expect(q("update saved_views set sort = 'id; drop' where owner = $1", [A])).rejects.toThrow(/saved_views_sort/);
  });

  it("tags stay on their own account, 20 an asset and 200 an account", async () => {
    const asset = async (owner: string, kind: string, key: string) => (await q("insert into assets (owner, kind, asset_key, label) values ($1, $2, $3, $3) returning id", [owner, kind, key])).rows[0].id as string;
    const site = await asset(A, "web_host", "tagged.test"), device = await asset(A, "device", "device:1"), theirs = await asset(B, "web_host", "b.test");
    await q("insert into account_tags (owner, name) select $1::uuid, 'tag ' || i from generate_series(1, 200) i", [A]);
    await expect(q("insert into account_tags (owner, name) values ($1, 'one more')", [A])).rejects.toThrow(/account_tags_limit/);
    await q("insert into account_tags (owner, name) values ($1, 'B tag')", [B]);
    const TAG = "insert into asset_tags (asset_id, tag_id, owner) select $1::uuid, id, $2::uuid from account_tags where owner = $3 order by name limit $4";
    await q(TAG, [site, A, A, 20]);
    await expect(q("insert into asset_tags (asset_id, tag_id, owner) select $1::uuid, id, owner from account_tags where owner = $2 order by name desc limit 1", [site, A])).rejects.toThrow(/asset_tags_limit/);
    await expect(q(TAG, [theirs, A, A, 1])).rejects.toThrow(/asset_tags_owner/);
    await expect(q(TAG, [theirs, B, A, 1])).rejects.toThrow(/asset_tags_owner/);
    await q(TAG, [device, A, A, 1]);

    // A device's tags are the account owner's alone; the team reads the rest.
    const seen = (actor: Actor) => asActor(db, actor, async (c) => [(await c.query("select 1 from account_tags")).rowCount, (await c.query("select distinct asset_id from asset_tags")).rows.map((r) => r.asset_id).sort()]);
    expect(await seen(asA)).toEqual([200, [site, device].sort()]);
    expect(await seen(asM)).toEqual([200, [site]]);
    expect(await seen(asB)).toEqual([1, []]);
    await asActor(db, asA, async (c) => {
      expect((await attempt(c, "insert into account_tags (owner, name) values ($1, 'x')", [A])).ok).toBe(false);
      const del = await attempt(c, "delete from asset_tags");
      expect(del.ok ? del.rowCount : 0).toBe(0);
    });
  });

  it("only the server runs the list's functions", async () => {
    for (const actor of [asA, anon]) {
      await asActor(db, actor, async (c) => {
        for (const sql of ["select * from threat_exposure_page($1, '{}', now(), 'priority', null, 10)", "select * from threat_exposure_groups($1, '{}', now(), 'none')", "select * from threat_exposure_matches($1, '{}', now())"]) {
          const r = await attempt(c, sql, [B]);
          expect([r.ok, r.code]).toEqual([false, "42501"]);
        }
      });
    }
  });

  it("existing rows keep their meaning", async () => {
    const cols = await q("select table_name, column_name, column_default from information_schema.columns where (table_name, column_name) in (('threat_risk_acceptances', 'kind'), ('scheduled_reports', 'kind'))");
    expect(Object.fromEntries(cols.rows.map((r) => [r.table_name, r.column_default]))).toEqual({ threat_risk_acceptances: "'accept_risk'::text", scheduled_reports: "'scan'::text" });
  });
});

const PORT = 3989; // PostgREST; the /rest/v1 proxy is on PORT + 1
const HOSTS = 200;
const THREATS = 25;
const DAY = 86_400_000;
const NOW = new Date();
const day = (ago: number) => new Date(NOW.getTime() - ago * DAY).toISOString().slice(0, 10);

describe.skipIf(!DB_TESTS_ENABLED || !POSTGREST_BIN)("the exposures list at 5,000 exposures (real PostgREST + Postgres)", () => {
  let db: TestDb;
  let postgrest: Postgrest;
  let client: SupabaseClient;
  let tags: Record<"sales" | "ops", string>;
  let oneAsset = "";
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);

  type Plain = {
    id: string; slug: string; kev: boolean; epss: number; asset: string; kind: string; label: string; criticality: string; environment: string | null; tags: string[];
    verdict: string; confidence: string; status: string | null; mitigated: boolean; assignee: string | null; due: number | null; first: number; priority: number;
  };
  let rows: Plain[] = [];

  beforeAll(async () => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
    db = await createTestDb();
    await seedPeople(db);
    await q("insert into subscriptions (owner, plan, status) values ($1, 'agency', 'active')", [A]);
    await q(
      `insert into threats (id, slug, name, status, current_version, published_at)
       select ('00000000-0000-4000-8000-' || lpad(i::text, 12, '0'))::uuid, 'threat-' || i, 'Threat ' || i, 'published', 1, now() from generate_series(1, $1::int) i`,
      [THREATS]
    );
    await q(
      `insert into threat_versions (threat_id, version, snapshot)
       select id, 1, jsonb_build_object('name', name, 'severity', 'high', 'cves', jsonb_build_array('CVE-2026-' || (10000 + substr(slug, 8)::int))) from threats`
    );
    // Also a CVE no version lists, which must not count.
    await q(`insert into threat_cves (threat_id, cve_id, kev_date_added, epss) select id, 'CVE-2026-' || (10000 + substr(slug, 8)::int), case when substr(slug, 8)::int % 3 = 0 then current_date end, substr(slug, 8)::int / 25.0 from threats`);
    await q(`insert into threat_cves (threat_id, cve_id, kev_date_added, epss) select id, 'CVE-2025-' || (20000 + substr(slug, 8)::int), current_date, 1 from threats where substr(slug, 8)::int = 1`);
    // 160 websites, and a service on each of the first 40.
    await q(`insert into threat_assets (owner, kind, asset_key, label) select $1::uuid, 'web_host', 'h' || lpad(i::text, 3, '0') || '.test', 'h' || lpad(i::text, 3, '0') || '.test' from generate_series(1, $2::int - 40) i`, [A, HOSTS]);
    await q(`insert into threat_assets (owner, kind, asset_key, label) select $1::uuid, 'service', 'h' || lpad(i::text, 3, '0') || '.test:443/tcp', 'h' || lpad(i::text, 3, '0') || '.test port 443' from generate_series(1, 40) i`, [A]);
    // Every third website isn't on the register yet.
    await q(
      `insert into assets (owner, kind, asset_key, label, criticality, environment)
       select owner, kind, asset_key, label, (array['low', 'normal', 'high'])[1 + substr(asset_key, 2, 3)::int % 3], (array['production', 'test', null])[1 + (substr(asset_key, 2, 3)::int / 3) % 3]
       from threat_assets where kind = 'web_host' and substr(asset_key, 2, 3)::int % 3 <> 0`
    );
    const made = await q("insert into account_tags (owner, name) values ($1, 'Sales'), ($1, 'Ops') returning id, name", [A]);
    tags = { sales: made.rows.find((r) => r.name === "Sales").id, ops: made.rows.find((r) => r.name === "Ops").id };
    await q("insert into asset_tags (asset_id, tag_id, owner) select id, $1::uuid, owner from assets where substr(asset_key, 2, 3)::int <= 40", [tags.sales]);
    await q("insert into asset_tags (asset_id, tag_id, owner) select id, $1::uuid, owner from assets where substr(asset_key, 2, 3)::int between 30 and 60", [tags.ops]);
    await q(
      `insert into threat_exposures (owner, threat_id, asset_id, verdict, confidence, reason, evidence_hash, catalogue_version, status, priority, assignee, due_at, first_seen_at, evidence)
       select $1::uuid, t.id, a.id,
         (array['exposed', 'possibly_exposed', 'not_seen', 'error'])[1 + n % 4], (array['high', 'medium', 'low'])[1 + n % 3], 'version_in_range', 'h', 1,
         (array['open', 'in_progress', 'patched_unverified', 'verified_fixed', 'no_longer_seen', 'risk_requested', 'risk_accepted', null])[1 + n % 8],
         n % 101, case n % 5 when 0 then $1::uuid when 1 then $2::uuid end,
         -- An hour past the day, so none changes side while the tests run.
         case when n % 7 > 0 then $3::timestamptz + (n % 30 - 10) * interval '1 day' + interval '1 hour' end, $3::timestamptz - (n % 60) * interval '1 day',
         jsonb_build_object('source', 'web_tech', 'observed', jsonb_build_object('product', repeat('x', 400)))
       from (select id, row_number() over (order by slug) as tn from threats) t
       cross join (select id, row_number() over (order by label) as an from threat_assets) a
       cross join lateral (select (t.tn * 7 + a.an * 13)::int as n) x`,
      [A, M, NOW.toISOString()]
    );
    await q("insert into threat_exposure_mitigations (owner, exposure_id, description, removed_at) select owner, id, 'Blocked', case when priority % 2 = 0 then now() end from threat_exposures where priority < 30");
    // Account B has one too, which must never show up.
    const b = await q("insert into threat_assets (owner, kind, asset_key, label) values ($1, 'web_host', 'h001.test', 'h001.test') returning id", [B]);
    await q("insert into threat_exposures (owner, threat_id, asset_id, verdict, confidence, reason, evidence_hash, catalogue_version, status, priority) values ($1, '00000000-0000-4000-8000-000000000001', $2, 'exposed', 'high', 'version_in_range', 'h', 1, 'open', 100)", [B, b.rows[0].id]);
    await q("analyze");

    // The same rows read plainly, joined here in JavaScript rather than by the function under test.
    const raw = await q(
      `select e.id, t.slug, e.asset_id, a.kind, a.label, a.asset_key, e.verdict, e.confidence, e.status, e.assignee, e.due_at, e.first_seen_at, e.priority,
         exists (select 1 from threat_exposure_mitigations m where m.exposure_id = e.id and m.removed_at is null) as mitigated
       from threat_exposures e join threats t on t.id = e.threat_id join threat_assets a on a.id = e.asset_id where e.owner = $1`,
      [A]
    );
    const register = new Map((await q("select asset_key, criticality, environment, array(select tag_id::text from asset_tags where asset_id = assets.id) as tags from assets where owner = $1", [A])).rows.map((r) => [r.asset_key, r]));
    rows = raw.rows.map((r) => {
      const n = Number(r.slug.slice(7));
      const ctx = register.get(r.asset_key.replace(/:\d+\/[a-z]+$/, ""));
      return {
        id: r.id, slug: r.slug, kev: n % 3 === 0, epss: n / 25, asset: r.asset_id, kind: r.kind, label: r.label, criticality: ctx?.criticality ?? "normal", environment: ctx?.environment ?? null, tags: ctx?.tags ?? [],
        verdict: r.verdict, confidence: r.confidence, status: r.status, mitigated: r.mitigated, assignee: r.assignee, due: r.due_at ? r.due_at.getTime() : null, first: r.first_seen_at.getTime(), priority: r.priority,
      };
    });
    oneAsset = rows[0].asset;

    postgrest = await startPostgrest(db, PORT);
    client = postgrest.client;
    holder.client = client;
  }, 120_000);

  afterAll(async () => {
    vi.unstubAllEnvs();
    postgrest?.stop();
    await db?.drop();
  });

  /** The same list three ways: the page's route, the API's route, and the library a saved view runs through. */
  async function viaRoute(route: (req: NextApiRequest, res: NextApiResponse) => unknown, caller: unknown, filters: ExposureFilterSet, sort: ExposureSort): Promise<string[]> {
    const out: string[] = [];
    let cursor = "";
    do {
      holder.caller = caller;
      const { req, res } = createMocks<NextApiRequest, NextApiResponse>({ method: "GET", query: { ...Object.fromEntries(filtersToParams(filters)), sort, limit: "100", ...(cursor ? { cursor } : {}) } });
      await route(req, res);
      const body = res._getJSONData() as { exposures: Array<{ id: string }>; nextCursor?: string | null; next_cursor?: string | null };
      if (res._getStatusCode() !== 200) throw new Error(JSON.stringify(body));
      out.push(...body.exposures.map((e) => e.id));
      cursor = body.nextCursor ?? body.next_cursor ?? "";
    } while (cursor);
    return out;
  }
  const page = (f: ExposureFilterSet, sort: ExposureSort = "priority") => viaRoute(listRoute, { ownerId: A, via: "session" }, f, sort);
  const api = (f: ExposureFilterSet, sort: ExposureSort = "priority") => viaRoute(apiRoute, { ownerId: A, via: "key", scopes: ["threats:read"] }, f, sort);
  async function savedView(f: ExposureFilterSet, sort: ExposureSort = "priority"): Promise<string[]> {
    const scope = { ownerId: A, callerId: A, role: "owner" as const };
    const made = await createView(client, scope, { name: "Check", filters: f, sort, group: null, columns: ["threat"], shared: false, is_default: false });
    if (!made.ok) throw new Error(made.error);
    const listed = await listViews(client, scope);
    const view = listed.ok ? listed.views.find((v) => v.id === made.view.id) : undefined;
    if (!view || view.broken) throw new Error("the saved view didn't come back");
    await deleteView(client, scope, view.id);
    // What the page does when a view is opened: ask for the view's own filters.
    return page(view.filters, view.sort);
  }

  const t = (days: number) => NOW.getTime() + days * DAY;
  const active = (r: Plain) => r.due !== null && ["open", "in_progress", "patched_unverified", "risk_requested"].includes(r.status ?? "");
  const isOpen = (r: Plain) => (r.status === "open" && !r.mitigated) || r.status === "risk_requested";
  const CASES: Array<[string, () => ExposureFilterSet, (r: Plain) => boolean]> = [
    ["threat", () => ({ threat: ["threat-3", "threat-7"] }), (r) => r.slug === "threat-3" || r.slug === "threat-7"],
    ["verdict", () => ({ verdict: ["exposed", "error"] }), (r) => r.verdict === "exposed" || r.verdict === "error"],
    ["confidence", () => ({ confidence: ["low"] }), (r) => r.confidence === "low"],
    ["status open", () => ({ status: ["open"] }), isOpen],
    ["status mitigated", () => ({ status: ["mitigated"] }), (r) => r.status === "open" && r.mitigated],
    ["status in progress", () => ({ status: ["in_progress"] }), (r) => r.status === "in_progress"],
    ["status awaiting validation", () => ({ status: ["awaiting_validation"] }), (r) => r.status === "patched_unverified"],
    ["status accepted and resolved", () => ({ status: ["accepted_risk", "resolved"] }), (r) => ["risk_accepted", "verified_fixed", "no_longer_seen"].includes(r.status ?? "")],
    ["asset_kind", () => ({ asset_kind: ["service"] }), (r) => r.kind === "service"],
    ["asset", () => ({ asset: oneAsset }), (r) => r.asset === oneAsset],
    ["tag", () => ({ tag: [tags.sales] }), (r) => r.tags.includes(tags.sales)],
    ["tag or none", () => ({ tag: [tags.ops, "none"] }), (r) => r.tags.length === 0 || r.tags.includes(tags.ops)],
    ["criticality", () => ({ criticality: ["normal"] }), (r) => r.criticality === "normal"],
    ["environment", () => ({ environment: ["production", "none"] }), (r) => r.environment === "production" || r.environment === null],
    ["assignee me", () => ({ assignee: "me" }), (r) => r.assignee === A],
    ["assignee someone", () => ({ assignee: M }), (r) => r.assignee === M],
    ["unassigned", () => ({ assignee: "unassigned" }), (r) => r.assignee === null],
    ["overdue", () => ({ deadline: ["overdue"] }), (r) => active(r) && r.due! < t(0)],
    ["due soon", () => ({ deadline: ["due_soon"] }), (r) => active(r) && r.due! >= t(0) && r.due! < t(7)],
    ["on time", () => ({ deadline: ["on_time"] }), (r) => active(r) && r.due! >= t(7)],
    ["kev", () => ({ kev: true }), (r) => r.kev],
    ["not kev", () => ({ kev: false }), (r) => !r.kev],
    ["min_epss", () => ({ min_epss: 0.6 }), (r) => r.epss >= 0.6],
    ["first seen", () => ({ first_seen_from: day(25), first_seen_to: day(15) }), (r) => r.first >= Date.parse(day(25)) && r.first < Date.parse(day(15)) + DAY],
    ["q", () => ({ q: "H01" }), (r) => r.label.startsWith("h01")],
    ["several at once", () => ({ verdict: ["exposed"], kev: true, criticality: ["high"], tag: [tags.sales] }), (r) => r.verdict === "exposed" && r.kev && r.criticality === "high" && r.tags.includes(tags.sales)],
  ];

  it.each(CASES)("%s: the page, a saved view and the API agree, and match the rows", async (_n, filters, matches) => {
    const want = rows.filter(matches).map((r) => r.id).sort();
    expect(want.length).toBeGreaterThan(0);
    expect(want.length).toBeLessThan(rows.length);
    const onPage = await page(filters());
    expect([...onPage].sort()).toEqual(want);
    expect(await savedView(filters())).toEqual(onPage);
    expect(await api(filters())).toEqual(onPage);
    expect(await countExposures(client, { ownerId: A, viewerId: A, now: NOW }, filters())).toBe(want.length);
  }, 60_000);

  it.each(STARTER_VIEWS)("the starter view $name runs", async (view) => {
    const ids = await page(view.filters, view.sort);
    expect(await api(view.filters, view.sort)).toEqual(ids);
    expect(ids.length).toBeGreaterThan(0);
  }, 60_000);

  it.each(EXPOSURE_SORTS)("sorted by %s: every row once, in order, across pages", async (sort) => {
    const ids = await page({}, sort);
    expect(ids).toHaveLength(THREATS * HOSTS);
    expect(new Set(ids).size).toBe(ids.length);
    const byId = new Map(rows.map((r) => [r.id, r]));
    const key = (r: Plain): number | string => (sort === "priority" ? -r.priority : sort === "first_seen" ? -r.first : sort === "asset" ? r.label : active(r) ? r.due! : Number.MAX_SAFE_INTEGER);
    const keys = ids.map((i) => key(byId.get(i)!));
    if (sort !== "asset") expect(keys).toEqual([...keys].sort((a, b) => Number(a) - Number(b)));
    else expect(new Set(keys.filter((k, i) => k !== keys[i - 1])).size).toBe(HOSTS); // Each asset's rows are together.
  }, 60_000);

  it("groups count what their filter lists", async () => {
    const scope = { ownerId: A, viewerId: A, now: NOW };
    for (const group of EXPOSURE_GROUPS) {
      const r = await loadExposureGroups(client, scope, { verdict: ["exposed"] }, group);
      if (!r.ok) throw new Error(r.error);
      expect(r.groups.length).toBeGreaterThan(1);
      const g = r.groups[0];
      const own: ExposureFilterSet = group === "threat" ? { threat: [g.key!] } : group === "asset" ? { asset: g.key! } : group === "owner" ? { assignee: g.key! } : { tag: [g.key!] };
      expect([group, (await page({ verdict: ["exposed"], ...own })).length]).toEqual([group, g.total]);
      if (group !== "tag") expect(r.groups.reduce((s, x) => s + x.total, 0)).toBe(group === "asset" ? r.groups.reduce((s, x) => s + x.exposed, 0) : rows.filter((x) => x.verdict === "exposed").length);
    }
  }, 60_000);

  it("lists a page in under 300 ms, filtered or not", async () => {
    const scope = { ownerId: A, viewerId: A };
    const shapes: Array<[ExposureFilterSet, ExposureSort]> = [[{}, "priority"], [{ verdict: ["exposed"], kev: true }, "due"], [{ tag: [tags.sales], environment: ["production"] }, "asset"], [{ status: ["open", "mitigated"], deadline: ["overdue"] }, "priority"]];
    for (const [filters, sort] of shapes) {
      const times: number[] = [];
      for (let i = 0; i < 5; i++) {
        const start = performance.now();
        const r = await loadExposureList(client, scope, { filters, sort, limit: 50 });
        times.push(performance.now() - start);
        expect(r.ok).toBe(true);
      }
      // The middle one: a shared CI machine can stall any single query.
      expect([JSON.stringify(filters), times.sort((a, b) => a - b)[2] < 300, times.map(Math.round)]).toEqual([JSON.stringify(filters), true, times.map(Math.round)]);
    }
  }, 60_000);

  it("a bulk action on 100 rows writes 100 audit rows", async () => {
    const picked = rows.filter((r) => r.status === "open" || r.status === "in_progress").slice(0, 100);
    const ids = picked.map((r) => r.id);
    const unassigned = picked.filter((r) => r.assignee !== M).length;
    const r = await runBulk(client, { ownerId: A, actorId: A, role: "owner", action: { action: "assign", ids, assignee: M } as never });
    expect(r).toMatchObject({ ok: true, failed: 0, changed: unassigned });
    const none = await runBulk(client, { ownerId: A, actorId: A, role: "owner", action: { action: "assign", ids, assignee: null } as never });
    expect(none).toMatchObject({ ok: true, failed: 0, changed: 100 });
    const audits = await q("select count(*)::int as n, count(distinct resource_id)::int as ids from audit_logs where action = 'threat_exposure.assigned' and metadata ->> 'to' is null");
    expect(audits.rows[0]).toEqual({ n: 100, ids: 100 });
  }, 60_000);

  it("tags through the library, with the database's limits in words", async () => {
    const made = await createTag(client, { ownerId: A, actorId: A, role: "owner", name: "Warehouse" });
    if (!made.ok) throw new Error(made.error);
    expect(await createTag(client, { ownerId: A, actorId: A, role: "owner", name: "warehouse" })).toMatchObject({ ok: false, status: 409 });
    const asset = (await q("select id, kind from assets where owner = $1 and asset_key = 'h100.test'", [A])).rows[0];
    const tag = (tagId: string) => setAssetTag(client, { ownerId: A, actorId: A, role: "owner", asset, tag: { id: tagId, name: "x" }, on: true } as never);
    expect((await tag(made.tag.id)).ok).toBe(true);
    await q("insert into account_tags (owner, name) select $1::uuid, 'extra ' || i from generate_series(1, 20) i", [A]);
    const extra = (await q("select id from account_tags where name like 'extra %'")).rows.map((x) => x.id as string);
    const results = [];
    for (const x of extra) results.push(await tag(x));
    expect(results.filter((x) => x.ok)).toHaveLength(19);
    expect(results.find((x) => !x.ok)).toMatchObject({ error: expect.stringContaining("20 tags") });
  }, 60_000);
});
