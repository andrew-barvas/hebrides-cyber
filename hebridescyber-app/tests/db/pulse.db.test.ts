// Pulse (src/lib/pulse.ts) against a real database through a real PostgREST.
// The unit tests use fakes, which can't confirm that the column names exist or
// that PostgREST accepts the nested embed.
//
// Needs the PostgREST binary: set POSTGREST_BIN to its path (the db-tests
// workflow downloads the official release). Skipped without it.
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";
import { POSTGREST_BIN, startPostgrest, type Postgrest } from "./postgrest";
import { loadPulse } from "../../src/lib/pulse";
import { loadPulseScope, pulseTags, UNTAGGED } from "../../src/lib/pulseTags";

const enabled = DB_TESTS_ENABLED && !!POSTGREST_BIN;

const PORT = 3983; // PostgREST; the /rest/v1 proxy is on PORT + 1
const OWNER = "aaaaaaaa-0000-0000-0000-0000000000e1";
const OTHER = "bbbbbbbb-0000-0000-0000-0000000000e2";

describe.skipIf(!enabled)("Pulse against real PostgREST + Postgres", () => {
  let db: TestDb;
  let postgrest: Postgrest;
  let client: SupabaseClient;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);

  beforeAll(async () => {
    vi.stubEnv("THREAT_WATCH_ENABLED", "true");
    vi.stubEnv("ASSET_REGISTER_ENABLED", "true");
    db = await createTestDb();
    await q("insert into auth.users (id, email) values ($1, 'owner@example.test'), ($2, 'other@example.test')", [OWNER, OTHER]);
    await q("insert into subscriptions (owner, plan, status) values ($1, 'agency', 'active') on conflict (owner) do update set plan = 'agency', status = 'active'", [OWNER]);
    await q("insert into monitored_targets (owner, target_url) values ($1, 'https://shop.test'), ($1, 'https://quiet.test')", [OWNER]);
    for (const owner of [OWNER, OTHER]) {
      const scan = await q("insert into scans (owner, target_url, status, created_at) values ($1, 'https://shop.test', 'completed', now() - interval '1 day') returning id", [owner]);
      await q("insert into scan_results (scan_id, results) values ($1, $2)", [
        scan.rows[0].id,
        JSON.stringify({ tls: { status: "checked", certificateExpiresAt: new Date(Date.now() + 5 * 86_400_000).toISOString() } }),
      ]);
    }
    for (const owner of [OWNER, OTHER]) {
      await q(
        `insert into finding_lifecycle (owner, target_host, check_id, severity, title, first_seen_at, last_seen_at, resolved_at) values
          ($1, 'shop.test', 'c.new', 'high', 'New', now() - interval '2 days', now(), null),
          ($1, 'shop.test', 'c.fixed', 'low', 'Fixed', now() - interval '12 days', now() - interval '9 days', now() - interval '2 days')`,
        [owner]
      );
      await q("insert into assets (owner, kind, asset_key, label, status) values ($1, 'web_host', 'shop.test', 'shop.test', 'active'), ($1, 'web_host', 'gone.test', 'gone.test', 'retired')", [owner]);
    }
    for (const owner of [OWNER, OTHER]) {
      const items = [{ owner, host: "shop.test", check_id: "c.new", first_seen_at: new Date().toISOString(), resolved_at: new Date(Date.now() - 3 * 86_400_000).toISOString(), found_at: new Date(Date.now() - 86_400_000).toISOString() }];
      await q("insert into audit_logs (owner, action, resource_type, metadata) values ($1, 'finding.reopened', 'finding', $2)", [owner, JSON.stringify({ count: 1, items })]);
    }
    postgrest = await startPostgrest(db, PORT);
    client = postgrest.client;
  }, 120_000);

  afterAll(async () => {
    vi.unstubAllEnvs();
    postgrest?.stop();
    await db?.drop();
  });

  it("reads every part of Pulse, for that account only", async () => {
    const pulse = await loadPulse(client, OWNER);
    expect(pulse.couldNotCheck).toEqual([]);
    expect(pulse.sites).toMatchObject({ monitored: 2 });
    expect(pulse.certificates).toEqual({ expired: 0, expiringSoon: 1, unknown: 1 });
    expect(pulse.findings).not.toBeNull();
    expect(pulse.threats).toEqual({ exposed: 0, unsettled: 0 });
    expect(pulse.change).toMatchObject({ found: 1, fixed: 1 });
    expect(pulse.cameBack).toMatchObject({ count: 1, items: [{ checkId: "c.new" }] });
    expect(pulse.timeToFix).toMatchObject({ cases: 1 });
    expect(pulse.timeToFix?.medianDays).toBeCloseTo(10, 2);
    expect(pulse.assets).toEqual({ known: 1, byKind: [{ kind: "web_host", known: 1, seenRecently: 1 }] });
  });

  it("splits by tag, and the parts add up", async () => {
    await q("insert into uptime_monitors (owner, target_url, provider, external_id, last_status, last_checked_at) values ($1, 'https://shop.test', 'uptimerobot', '1', 'down', now()), ($1, 'https://quiet.test', 'uptimerobot', '2', 'down', now())", [OWNER]);
    const tag = (await q("insert into account_tags (owner, name) values ($1, 'Client A') returning id", [OWNER])).rows[0].id as string;
    await q("insert into account_tags (owner, name) values ($1, 'Theirs')", [OTHER]);
    await q("insert into asset_tags (owner, asset_id, tag_id) select $1, id, $2 from assets where owner = $1 and asset_key = 'shop.test'", [OWNER, tag]);
    // Threat Watch keeps its own asset rows; a service follows its website's tags.
    const threat = (await q("insert into threats (slug, name) values ('tagged-threat', 'Tagged threat') returning id")).rows[0].id;
    for (const [kind, key] of [["web_host", "shop.test"], ["service", "shop.test:22/tcp"], ["web_host", "quiet.test"]]) {
      const asset = (await q("insert into threat_assets (owner, kind, asset_key, label) values ($1, $2, $3, $3) returning id", [OWNER, kind, key])).rows[0].id;
      await q("insert into threat_exposures (owner, threat_id, asset_id, verdict, confidence, reason, evidence_hash, catalogue_version, status) values ($1, $2, $3, 'exposed', 'high', 'version_in_range', 'h', 1, 'open')", [OWNER, threat, asset]);
    }
    expect(await pulseTags(client, OWNER)).toMatchObject([{ id: tag, name: "Client A" }]);
    const part = async (which: string) => {
      const pulse = await loadPulse(client, OWNER, new Date(), { scope: await loadPulseScope(client, OWNER, which) });
      expect(pulse.couldNotCheck).toEqual([]);
      return [pulse.sites?.monitored, pulse.uptime?.down, pulse.change?.found, pulse.assets?.known, pulse.certificates?.expiringSoon, pulse.threats?.exposed];
    };
    expect(await part(tag)).toEqual([1, 1, 1, 1, 1, 2]);
    expect(await part(UNTAGGED)).toEqual([1, 1, 0, 0, 0, 1]);
  });
});
