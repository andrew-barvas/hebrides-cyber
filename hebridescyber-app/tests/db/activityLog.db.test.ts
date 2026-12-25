// The account's activity log (src/lib/activityLog.ts) through a real PostgREST:
// its paging filter compares times to the microsecond and ids, which fakes
// can't confirm. Skipped without POSTGREST_BIN, which the db-tests workflow sets.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";
import { POSTGREST_BIN, startPostgrest, type Postgrest } from "./postgrest";
import { loadActivity, mayReadActivity, readCursor } from "../../src/lib/activityLog";

const PORT = 4021; // PostgREST; the /rest/v1 proxy is on PORT + 1
const ANN = "aaaaaaaa-0000-4000-8000-0000000000f1";
const BOB = "bbbbbbbb-0000-4000-8000-0000000000f1";
const CARL = "cccccccc-0000-4000-8000-0000000000f1";
const WINDOW = { from: "2026-12-01T00:00:00.000Z", to: "2026-12-31T00:00:00.000Z" };

describe.skipIf(!DB_TESTS_ENABLED || !POSTGREST_BIN)("the activity log against real PostgREST + Postgres", () => {
  let db: TestDb;
  let postgrest: Postgrest;
  let client: SupabaseClient;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);

  beforeAll(async () => {
    db = await createTestDb();
    await q("insert into auth.users (id, email) values ($1, 'ann@act.test'), ($2, 'bob@act.test'), ($3, 'carl@act.test')", [ANN, BOB, CARL]);
    await q("update users set is_admin = true where id = $1", [CARL]);
    await q("with t as (insert into teams (name, owner_id) values ('Ann', $1) returning id) insert into team_members (team_id, user_id, role) select id, $2, 'auditor' from t", [ANN, BOB]);
    // 450 events, in runs of ten a microsecond apart or at the same moment.
    await q(
      `insert into audit_logs (owner, actor, actor_email, action, resource_id, created_at)
       select $1::uuid, case when g % 3 = 0 then $2::uuid else $1::uuid end, 'x@act.test', case when g % 7 = 0 then 'phishing_campaign.scheduled' else 'team.invite_created' end, g::text,
              '2026-12-20T12:00:00.123456Z'::timestamptz - (g / 10) * interval '1 microsecond'
         from generate_series(1, 450) g`,
      [ANN, CARL]
    );
    await q("insert into audit_logs (owner, action, created_at) values ($1, 'team.invite_created', '2026-12-20T12:00:00Z')", [BOB]);
    postgrest = await startPostgrest(db, PORT);
    client = postgrest.client;
  }, 120_000);

  afterAll(async () => {
    postgrest?.stop();
    await db?.drop();
  });

  it("gives every shown event once, page by page, and names no staff", async () => {
    const seen: Array<string | null> = [];
    let cursor: string | null = null;
    for (let page = 0; page < 20; page++) {
      const r = await loadActivity(client, ANN, { window: WINDOW, limit: 37, area: "team", after: cursor ? readCursor(cursor) : null });
      if (!r.ok) throw new Error(r.error);
      seen.push(...r.rows.map((x) => x.resource_id));
      expect(r.rows.some((x) => x.actor === CARL || (x.who === "x@act.test" && Number(x.resource_id) % 3 === 0))).toBe(false);
      cursor = r.next;
      if (!cursor) break;
    }
    const expected = Array.from({ length: 450 }, (_, i) => i + 1).filter((g) => g % 7 !== 0);
    expect(seen).toHaveLength(expected.length);
    expect(new Set(seen)).toEqual(new Set(expected.map(String)));
  });

  it("lets the team's auditor read it, and nobody outside the team", async () => {
    expect(await mayReadActivity(client, BOB, ANN)).toBe(true);
    expect(await mayReadActivity(client, CARL, ANN)).toBe(false);
    expect(await mayReadActivity(client, ANN, BOB)).toBe(false);
  });
});
