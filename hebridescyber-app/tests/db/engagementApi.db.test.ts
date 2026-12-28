// @vitest-environment node
// Migration 168: a key can be given engagements:read and a webhook the
// engagement events, and nothing that already exists gains either.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DEFAULT_KEY_SCOPES, API_SCOPES } from "@/lib/apiScopes";
import { ENGAGEMENT_EVENT_TYPES, WEBHOOK_EVENT_TYPES } from "@/lib/threatWatch/alertRouting";
import { DB_TESTS_ENABLED, createTestDb, listMigrations, readMigration, type TestDb } from "./harness";

const A = "aaaaaaaa-0000-4000-8000-0000000001a6";
const THIS = "168_engagement_api.sql";
/** Everything migration 165 allows. */
const BEFORE_SCOPES = ["summary:read", "scans:read", "scans:write", "findings:read", "sites:read", "sites:write", "devices:read", "threats:read", "threats:write", "assistant:read"];
const BEFORE_EVENTS = ["scan.completed", "scan.failed", "findings.new", "threat.exposure.opened", "threat.exposure.changed", "threat.exposure.resolved"];

describe.skipIf(!DB_TESTS_ENABLED)("the engagement API's scope and events (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  const all = async () => ({ keys: (await q("select * from api_keys order by id")).rows, hooks: (await q("select * from webhooks order by id")).rows });
  let before: Awaited<ReturnType<typeof all>>;

  // The customer's keys and webhooks are there first, as they will be in production.
  beforeAll(async () => {
    db = await createTestDb({ migrate: false });
    const files = listMigrations();
    expect(files).toContain(THIS);
    for (const file of files.slice(0, files.indexOf(THIS))) await q(readMigration(file));
    await q("insert into auth.users (id, email) values ($1, 'a@ea.test')", [A]);
    await q("insert into api_keys (owner, name, key_hash, key_prefix) values ($1, 'default', 'h1', 'hc_a')", [A]);
    await q("insert into api_keys (owner, name, key_hash, key_prefix, scopes) values ($1, 'everything', 'h2', 'hc_b', $2)", [A, BEFORE_SCOPES]);
    await q("insert into webhooks (owner, url, secret) values ($1, 'https://hooks.test/x', 's')", [A]);
    await q("insert into webhooks (owner, url, secret, events) values ($1, 'https://hooks.test/y', 's', $2)", [A, BEFORE_EVENTS]);
    before = await all();
    await q(readMigration(THIS));
    for (const file of files.slice(files.indexOf(THIS))) await q(readMigration(file));
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("gives existing keys and webhooks nothing new, though it ran twice", async () => {
    const after = await all();
    expect(after.keys.map((k) => k.scopes)).toEqual(before.keys.map((k) => k.scopes));
    expect(after.hooks.map((h) => h.events)).toEqual(before.hooks.map((h) => h.events));
    expect(after.keys.flatMap((k) => k.scopes)).not.toContain("engagements:read");
    expect(after.hooks.flatMap((h) => h.events).filter((e: string) => e.startsWith("engagement."))).toEqual([]);
  });

  it("gives a new key or webhook neither unless it is chosen", async () => {
    const key = await q("insert into api_keys (owner, name, key_hash, key_prefix) values ($1, 'new', 'h3', 'hc_c') returning scopes", [A]);
    expect(key.rows[0].scopes).toEqual([...DEFAULT_KEY_SCOPES]);
    const hook = await q("insert into webhooks (owner, url, secret) values ($1, 'https://hooks.test/z', 's') returning events", [A]);
    expect(hook.rows[0].events).toEqual(["scan.completed"]);
  });

  it("lets every scope and event the code knows be chosen, all at once, and nothing else", async () => {
    await q("update api_keys set scopes = $1 where key_hash = 'h1'", [[...API_SCOPES]]);
    await q("update webhooks set events = $1 where url = 'https://hooks.test/x'", [[...WEBHOOK_EVENT_TYPES]]);
    await q("update webhooks set events = $1 where url = 'https://hooks.test/y'", [[...ENGAGEMENT_EVENT_TYPES]]);
    await expect(q("update api_keys set scopes = '{engagements:write}' where key_hash = 'h1'")).rejects.toThrow(/api_keys_scopes_check/);
    await expect(q("update webhooks set events = '{engagement.started}' where url = 'https://hooks.test/x'")).rejects.toThrow(/webhooks_events_check/);
  });
});
