// @vitest-environment node
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import {
  DB_TESTS_ENABLED,
  createTestDb,
  listMigrations,
  readMigration,
  type TestDb,
} from "./harness";

// Migrations that are NOT safe to re-run on a fully migrated database today.
// Every other migration must re-apply cleanly (the repo convention since
// 002_improvements.sql is "all statements are safe to re-run"). The set may
// only shrink: fixing one means deleting it here.
const KNOWN_NON_IDEMPOTENT: Record<string, string> = {
  "001_init.sql": "create policy without a preceding drop policy if exists",
  "008_scan_jobs.sql": "claim_scan_job was redefined by 010 with a new return type; 008 cannot replace it",
  "017_users_admin_lockdown.sql": "create policy without a preceding drop policy if exists",
  "018_monitored_targets_plan_cap.sql": "create policy without a preceding drop policy if exists",
  "037_ip_allowlist.sql": "create policy without a preceding drop policy if exists",
};

// Numbers that are intentionally absent from the sequence.
const KNOWN_GAPS = new Set([23]);

describe.skipIf(!DB_TESTS_ENABLED)("migrations (real Postgres)", () => {
  let db: TestDb;

  beforeAll(async () => {
    // createTestDb applies every migration in order and throws, naming the
    // file, on the first failure.
    db = await createTestDb();
  });

  afterAll(async () => {
    await db?.drop();
  });

  it("has an ordered, duplicate-free numbering", () => {
    const nums = listMigrations().map((f) => {
      const m = /^(\d{3})_[a-z0-9_]+\.sql$/.exec(f);
      expect(m, `bad migration filename: ${f}`).not.toBeNull();
      return Number(m![1]);
    });
    expect(new Set(nums).size).toBe(nums.length);
    for (let i = 1; i < nums.length; i++) {
      expect(nums[i]).toBeGreaterThan(nums[i - 1]);
      for (let gap = nums[i - 1] + 1; gap < nums[i]; gap++) {
        expect(KNOWN_GAPS.has(gap), `unexpected gap: migration ${gap} is missing`).toBe(true);
      }
    }
  });

  it("applies every migration in order on an empty database", async () => {
    const { rows } = await db.pool.query<{ n: string }>(
      "select count(*) n from pg_tables where schemaname = 'public'",
    );
    expect(Number(rows[0].n)).toBeGreaterThan(20);
  });

  it("re-applies idempotently, except the documented exceptions", async () => {
    const failed: string[] = [];
    for (const file of listMigrations()) {
      try {
        await db.pool.query(readMigration(file));
      } catch {
        failed.push(file);
      }
    }
    const unexpected = failed.filter((f) => !(f in KNOWN_NON_IDEMPOTENT));
    expect(unexpected, `non-idempotent migrations not on the known list: ${unexpected.join(", ")}`).toEqual([]);
  });

  it("has row level security enabled on every public table", async () => {
    const { rows } = await db.pool.query<{ relname: string }>(
      `select c.relname
         from pg_class c join pg_namespace n on n.oid = c.relnamespace
        where n.nspname = 'public' and c.relkind in ('r', 'p') and not c.relrowsecurity
        order by 1`,
    );
    expect(rows.map((r) => r.relname)).toEqual([]);
  });

  it("049 marks existing hostnames as already reported, but only when it first adds the column", async () => {
    const owner = "eeeeeeee-0000-0000-0000-000000000049";
    const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
    await q("insert into auth.users (id, email) values ($1, 'm049@x.test')", [owner]);
    await q("alter table asset_inventory drop column notified_at");
    await q("insert into asset_inventory (owner, target_url, hostname, kind, first_seen_at) values ($1, 'https://a.test', 'old.a.test', 'subdomain', '2026-01-01T00:00:00Z')", [owner]);

    await q(readMigration("049_attack_surface_monitoring.sql"));
    await q("insert into asset_inventory (owner, target_url, hostname, kind) values ($1, 'https://a.test', 'new.a.test', 'subdomain')", [owner]);
    await q(readMigration("049_attack_surface_monitoring.sql"));

    const { rows } = await q("select hostname, notified_at from asset_inventory where owner = $1 order by hostname", [owner]);
    expect(rows).toEqual([
      { hostname: "new.a.test", notified_at: null },
      { hostname: "old.a.test", notified_at: new Date("2026-01-01T00:00:00Z") },
    ]);
  });

  it("creates every key table", async () => {
    const { rows } = await db.pool.query<{ tablename: string }>(
      "select tablename from pg_tables where schemaname = 'public'",
    );
    const have = new Set(rows.map((r) => r.tablename));
    for (const t of [
      "scans", "scan_results", "subscriptions", "finding_lifecycle", "finding_triage",
      "ticket_links", "emerging_threat_alerts", "api_keys", "repo_connections",
      "monitored_targets", "audit_logs", "contact_enquiries", "verifications", "scan_jobs",
      "asset_inventory", "dns_snapshots", "deletion_requests", "offensive_scan_authorizations",
      "lookalike_domain_sweeps", "lookalike_domains", "tool_kill_switches", "email_events",
      "exploitability_assessments", "engagements", "engagement_scope_hosts", "exploit_chains", "exploit_simulations",
      "threat_assets", "threat_exposures", "threat_exposure_events", "threat_owner_summaries", "threat_eval_jobs", "threat_watch_runs",
      "threat_risk_acceptances", "threat_checklist_progress", "threat_rechecks",
    ]) {
      expect(have.has(t), `missing table ${t}`).toBe(true);
    }
  });

  it("keeps an authorisation with no engagement valid, and enforces the engagement constraints (migration 070)", async () => {
    const owner = "70700000-0000-0000-0000-000000000001";
    const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
    const auth = await q("insert into offensive_scan_authorizations (owner, target_host, authorized_by, scope) values ($1, 'legacy70.test', $1, 'ack') returning engagement_id", [owner]);
    expect(auth.rows[0].engagement_id).toBeNull();

    const bad = "insert into engagements (owner, reference, created_by, state) values ($1, 'bad', $1, 'nonsense')";
    await expect(q(bad, [owner])).rejects.toThrow(/engagements_state_check/);
    const backwards = "insert into engagements (owner, reference, created_by, window_start, window_end) values ($1, 'bad', $1, now(), now() - interval '1 day')";
    await expect(q(backwards, [owner])).rejects.toThrow(/engagements_window_check/);
  });

  it("removes an engagement's scope, chains and simulations with it (migrations 070, 071)", async () => {
    const owner = "70700000-0000-0000-0000-000000000002";
    const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
    const { rows } = await q("insert into engagements (owner, reference, created_by) values ($1, 'cascade', $1) returning id", [owner]);
    const id = rows[0].id;
    await q("insert into engagement_scope_hosts (engagement_id, owner, host, included, added_by) values ($1, $2, 'c.test', true, $2)", [id, owner]);
    await q("insert into exploit_chains (owner, engagement_id, chain_set, chain_count, model_version, catalogue_version) values ($1, $2, '{}', 0, 'exp-v1', 'pc-test')", [owner, id]);
    await q("insert into exploit_simulations (owner, engagement_id, requested_by, plan, model_version) values ($1, $2, $1, '{}', 'exp-v1')", [owner, id]);
    await q("delete from engagements where id = $1", [id]);
    for (const t of ["engagement_scope_hosts", "exploit_chains", "exploit_simulations"]) {
      const left = await q(`select 1 from ${t} where engagement_id = $1`, [id]);
      expect(left.rowCount, t).toBe(0);
    }
  });

  it("pins search_path on every SECURITY DEFINER function", async () => {
    const { rows } = await db.pool.query<{ proname: string }>(
      `select p.proname
         from pg_proc p join pg_namespace n on n.oid = p.pronamespace
        where n.nspname = 'public' and p.prosecdef
          and not exists (select 1 from unnest(coalesce(p.proconfig, '{}')) c where c like 'search_path=%')`,
    );
    expect(rows.map((r) => r.proname)).toEqual([]);
  });

  it("takes the four ways a scan can sign in to a site, and no others (migration 189)", async () => {
    const owner = "eeeeeeee-0000-0000-0000-000000000189";
    await db.pool.query("insert into auth.users (id, email) values ($1, 'm189@x.test')", [owner]);
    const { rows } = await db.pool.query<{ id: string }>("insert into monitored_targets (owner, target_url) values ($1, 'https://m188.test') returning id", [owner]);
    const save = (columns: string, values: string) => db.pool.query(`insert into target_auth_credentials (owner, monitored_target_id, ${columns}) values ($1, $2, ${values}) on conflict (monitored_target_id) do update set auth_type = excluded.auth_type`, [owner, rows[0].id]);
    await save("auth_type, cookie_value", "'cookie', 'x'");
    await save("auth_type, basic_username, basic_password", "'basic', 'x', 'x'");
    await save("auth_type, token_value, header_name, token_expires_at", "'bearer', 'x', 'X-API-Key', now()");
    await save("auth_type, oauth_token_url, oauth_client_id, oauth_client_secret, oauth_scope, oauth_audience, oauth_client_auth", "'oauth2', 'https://l.test', 'c', 'x', null, null, 'body'");
    await expect(save("auth_type", "'saml'")).rejects.toThrow(/auth_type_check/);
    await expect(save("auth_type, oauth_client_auth", "'oauth2', 'jwt'")).rejects.toThrow(/oauth_client_auth_check/);
  });

  // Migration 059: a new auth.users row must get a matching public.users
  // row automatically — before this, nothing but the seed script ever
  // inserted one, so a real customer's first sign-in left company_name/
  // is_admin reads coming back null.
  it("auto-creates a public.users profile row when a new auth.users row is inserted (migration 059)", async () => {
    const id = "eeeeeeee-0000-0000-0000-000000000001";
    await db.pool.query(
      "insert into auth.users (id, email, raw_user_meta_data) values ($1, $2, $3)",
      [id, "newsignup@example.test", { company_name: "Acme Ltd" }]
    );

    const { rows } = await db.pool.query<{ email: string; company_name: string | null }>(
      "select email, company_name from public.users where id = $1",
      [id]
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]).toEqual({ email: "newsignup@example.test", company_name: "Acme Ltd" });
  });

  it("leaves company_name null when no metadata was supplied at sign-up", async () => {
    const id = "eeeeeeee-0000-0000-0000-000000000002";
    await db.pool.query("insert into auth.users (id, email) values ($1, $2)", [id, "plain@example.test"]);

    const { rows } = await db.pool.query<{ company_name: string | null }>(
      "select company_name from public.users where id = $1",
      [id]
    );
    expect(rows[0].company_name).toBeNull();
  });
});
