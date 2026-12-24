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
    expect(pulse.threats).toEqual({ exposed: 0 });
  });
});
