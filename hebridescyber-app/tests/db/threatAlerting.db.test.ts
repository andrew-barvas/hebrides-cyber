// @vitest-environment node
// Threat Watch phase 3 against real Postgres (migration 094):
//   - RLS: the alert ledger, the routes and the webhook deliveries are read by
//     their owner only (not the team, not another account, not anon) and
//     written only by the service role;
//   - the ledger's one-row-per-asset-per-verdict-level key;
//   - claim_webhook_deliveries(): due rows only, SKIP LOCKED, the 10-minute
//     reclaim, not callable by signed-in users;
//   - the webhooks.events and api_keys.scopes defaults and allow-lists.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { API_SCOPES } from "../../src/lib/apiScopes";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type Actor, type TestDb } from "./harness";

const A = "aaaaaaaa-0000-0000-0000-0000000000a1"; // account A
const B = "bbbbbbbb-0000-0000-0000-0000000000b2"; // account B
const M = "cccccccc-0000-0000-0000-0000000000c3"; // member of A's team
const THREAT = "dddddddd-0000-4000-8000-0000000000d4";
const asA: Actor = { role: "authenticated", uid: A };
const asB: Actor = { role: "authenticated", uid: B };
const asM: Actor = { role: "authenticated", uid: M };
const anon: Actor = { role: "anon" };
const service: Actor = { role: "service_role" };

const OWNER_READ = ["threat_alerts", "threat_alert_routes", "webhook_deliveries"];

describe.skipIf(!DB_TESTS_ENABLED)("Threat Watch alerting tables (real Postgres)", () => {
  let db: TestDb;
  const ids: Record<string, { asset: string; exposure: string; webhook: string }> = {};
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  const count = (actor: Actor, sql: string, params: unknown[] = []) => asActor(db, actor, async (c) => (await c.query(sql, params)).rowCount ?? 0);

  beforeAll(async () => {
    db = await createTestDb();
    for (const [id, email] of [[A, "a@ta.test"], [B, "b@ta.test"], [M, "m@ta.test"]]) await q("insert into auth.users (id, email) values ($1, $2)", [id, email]);
    await q("insert into teams (id, name, owner_id) values ('eeeeeeee-0000-0000-0000-0000000000e5', 'A team', $1)", [A]);
    await q("insert into team_members (team_id, user_id) values ('eeeeeeee-0000-0000-0000-0000000000e5', $1)", [M]);
    await q("insert into threats (id, slug, name, status, current_version, published_at) values ($1, 'nemesiis', 'NemesIIS', 'published', 1, now())", [THREAT]);
    for (const owner of [A, B]) {
      const asset = await q("insert into threat_assets (owner, kind, asset_key, label) values ($1, 'web_host', $2, $2) returning id", [owner, `${owner.slice(0, 4)}.test`]);
      const ex = await q(
        "insert into threat_exposures (owner, threat_id, asset_id, verdict, confidence, reason, evidence_hash, catalogue_version, status) values ($1, $2, $3, 'exposed', 'high', 'version_in_range', 'h', 1, 'open') returning id",
        [owner, THREAT, asset.rows[0].id],
      );
      const hook = await q("insert into webhooks (owner, url, secret) values ($1, 'https://hooks.test/x', 'enc:s') returning id", [owner]);
      ids[owner] = { asset: asset.rows[0].id, exposure: ex.rows[0].id, webhook: hook.rows[0].id };
      await q("insert into threat_alerts (owner, threat_id, asset_id, exposure_id, verdict_rank, route) values ($1, $2, $3, $4, 2, 'urgent')", [owner, THREAT, ids[owner].asset, ids[owner].exposure]);
      await q("insert into threat_alert_routes (owner) values ($1)", [owner]);
      await q("insert into webhook_deliveries (owner, webhook_id, event_id, event_type, payload) values ($1, $2, $3, 'threat.exposure.opened', '{}')", [owner, ids[owner].webhook, `evt_${owner.slice(0, 8)}`]);
    }
  }, 60_000);

  afterAll(async () => {
    await db?.drop();
  });

  it.each(OWNER_READ)("%s: only the owner reads their rows, not their team", async (table) => {
    const read = (actor: Actor) => asActor(db, actor, async (c) => (await c.query(`select distinct owner from ${table}`)).rows.map((r) => r.owner));
    expect(await read(asA)).toEqual([A]);
    expect(await read(asB)).toEqual([B]);
    expect(await read(asM)).toEqual([]);
    expect(await count(anon, `select 1 from ${table}`)).toBe(0);
    expect(await count(service, `select 1 from ${table}`)).toBe(2);
  });

  it.each(OWNER_READ)("%s: no client writes", async (table) => {
    for (const actor of [asA, asM, anon]) {
      await asActor(db, actor, async (c) => {
        const upd = await attempt(c, `update ${table} set owner = owner`);
        expect(upd.ok ? upd.rowCount : 0).toBe(0);
        const del = await attempt(c, `delete from ${table}`);
        expect(del.ok ? del.rowCount : 0).toBe(0);
      });
    }
    expect(await count(service, `select 1 from ${table}`)).toBe(2);
  });

  it("refuses a forged ledger row, route or delivery from a signed-in owner", async () => {
    const forged = [
      ["insert into threat_alerts (owner, threat_id, asset_id, exposure_id, verdict_rank, route) values ($1, $2, $3, $4, 1, 'possibly')", [A, THREAT, ids[A].asset, ids[A].exposure]],
      ["insert into threat_alert_routes (owner) values ($1) on conflict do nothing", [M]],
      ["insert into webhook_deliveries (owner, webhook_id, event_id, event_type, payload) values ($1, $2, 'evt_forged0000', 'scan.completed', '{}')", [A, ids[A].webhook]],
    ] as const;
    for (const [sql, params] of forged) {
      const r = await asActor(db, asA, (c) => attempt(c, sql, [...params]));
      expect([r.ok, r.code]).toEqual([false, "42501"]);
    }
  });

  it("keeps one ledger row per asset per verdict level", async () => {
    await expect(
      q("insert into threat_alerts (owner, threat_id, asset_id, exposure_id, verdict_rank, route) values ($1, $2, $3, $4, 2, 'exposed')", [A, THREAT, ids[A].asset, ids[A].exposure]),
    ).rejects.toThrow(/duplicate key/);
    // The Possibly level is a separate row, so an upgrade re-alerts.
    await q("insert into threat_alerts (owner, threat_id, asset_id, exposure_id, verdict_rank, route) values ($1, $2, $3, $4, 1, 'possibly')", [A, THREAT, ids[A].asset, ids[A].exposure]);
    await expect(
      q("insert into threat_alerts (owner, threat_id, asset_id, exposure_id, verdict_rank, route) values ($1, $2, $3, $4, 3, 'urgent')", [B, THREAT, ids[B].asset, ids[B].exposure]),
    ).rejects.toThrow(/verdict_rank/);
    await q("delete from threat_alerts where verdict_rank = 1");
  });

  it("keeps the second escalation after the first", async () => {
    await expect(q("update threat_alert_routes set escalate_first_hours = 48, escalate_second_hours = 24 where owner = $1", [A])).rejects.toThrow(/escalation_order/);
  });

  it("doesn't let signed-in users or anon claim deliveries", async () => {
    for (const actor of [asA, anon]) {
      const r = await asActor(db, actor, (c) => attempt(c, "select * from claim_webhook_deliveries('x', 10)"));
      expect([r.ok, r.code]).toEqual([false, "42501"]);
    }
  });

  it("claims due deliveries once, skips later ones, and reclaims a stuck one after 10 minutes", async () => {
    await q("insert into webhook_deliveries (owner, webhook_id, event_id, event_type, payload, next_attempt_at) values ($1, $2, 'evt_later0000000', 'scan.completed', '{}', now() + interval '5 minutes')", [A, ids[A].webhook]);
    const first = await q("select * from claim_webhook_deliveries('w1', 10)");
    expect(first.rows.map((r) => r.event_id).sort()).toEqual([`evt_${A.slice(0, 8)}`, `evt_${B.slice(0, 8)}`]);
    expect(first.rows.every((r) => r.status === "delivering" && r.claimed_by === "w1")).toBe(true);
    expect((await q("select * from claim_webhook_deliveries('w2', 10)")).rowCount).toBe(0);
    await q("update webhook_deliveries set claimed_at = now() - interval '11 minutes' where event_id = $1", [`evt_${B.slice(0, 8)}`]);
    const again = await q("select * from claim_webhook_deliveries('w3', 10)");
    expect(again.rows.map((r) => [r.event_id, r.claimed_by])).toEqual([[`evt_${B.slice(0, 8)}`, "w3"]]);
  });

  it("delivers each event to each endpoint once, and only well-formed events", async () => {
    await expect(
      q("insert into webhook_deliveries (owner, webhook_id, event_id, event_type, payload) values ($1, $2, $3, 'threat.exposure.opened', '{}')", [A, ids[A].webhook, `evt_${A.slice(0, 8)}`]),
    ).rejects.toThrow(/duplicate key/);
    await expect(
      q("insert into webhook_deliveries (owner, webhook_id, event_id, event_type, payload) values ($1, $2, 'not-an-event', 'scan.completed', '{}')", [A, ids[A].webhook]),
    ).rejects.toThrow(/event_id/);
  });

  it("removes a webhook's deliveries with it", async () => {
    await q("delete from webhooks where id = $1", [ids[B].webhook]);
    expect((await q("select 1 from webhook_deliveries where owner = $1", [B])).rowCount).toBe(0);
  });

  it("subscribes existing webhooks to scan.completed only, and refuses unknown events", async () => {
    const { rows } = await q("select events from webhooks where id = $1", [ids[A].webhook]);
    expect(rows[0].events).toEqual(["scan.completed"]);
    await q("update webhooks set events = '{scan.completed,threat.exposure.opened}' where id = $1", [ids[A].webhook]);
    // Migration 153's events can be chosen, and are never given.
    await q("update webhooks set events = '{scan.failed,findings.new}' where id = $1", [ids[A].webhook]);
    await expect(q("update webhooks set events = '{scan.deleted}' where id = $1", [ids[A].webhook])).rejects.toThrow(/webhooks_events_check/);
    await expect(q("update webhooks set events = '{}' where id = $1", [ids[A].webhook])).rejects.toThrow(/webhooks_events_check/);
  });

  it("gives existing API keys the read and scan scopes, never threats:write, and refuses unknown scopes", async () => {
    const { rows } = await q("insert into api_keys (owner, name, key_hash, key_prefix) values ($1, 'k', 'hash-ta', 'hc_ta') returning scopes", [A]);
    expect(rows[0].scopes).toEqual(["scans:read", "scans:write", "findings:read", "threats:read"]);
    // summary:read (migration 148) can be chosen, and is never given.
    await q("update api_keys set scopes = '{summary:read}' where owner = $1", [A]);
    // So can the sites and devices scopes (migration 153): every scope the code knows, at once.
    await q("update api_keys set scopes = $2 where owner = $1", [A, [...API_SCOPES]]);
    // assistant:read (migration 165) can be chosen on its own too. The default above, and so every other key, is without it.
    await q("update api_keys set scopes = '{assistant:read}' where owner = $1", [A]);
    const other = await q("insert into api_keys (owner, name, key_hash, key_prefix) values ($1, 'k2', 'hash-tb', 'hc_tb') returning scopes", [B]);
    expect(other.rows[0].scopes).not.toContain("assistant:read");
    await expect(q("update api_keys set scopes = '{assistant:write}' where owner = $1", [A])).rejects.toThrow(/api_keys_scopes_check/);
    await expect(q("update api_keys set scopes = '{admin}' where owner = $1", [A])).rejects.toThrow(/api_keys_scopes_check/);
    await expect(q("update api_keys set scopes = '{}' where owner = $1", [A])).rejects.toThrow(/api_keys_scopes_check/);
  });

  it("records the owning account on audit rows, which clients still can't read", async () => {
    await q("insert into audit_logs (actor, owner, action) values (null, $1, 'threat_alert.failed')", [A]);
    expect(await count(asA, "select 1 from audit_logs")).toBe(0);
    expect(await count(service, "select 1 from audit_logs where owner = $1", [A])).toBe(1);
  });
});
