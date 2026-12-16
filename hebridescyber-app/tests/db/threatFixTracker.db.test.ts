// @vitest-environment node
// Threat Watch phase 5 against real Postgres (migration 097):
//   - RLS: risk acceptances, checklist ticks and rechecks are read by the
//     account and its team, and written only by the service role;
//   - one undecided request per exposure, 90 days (plus a day) at most;
//   - one open recheck per asset, and an outcome exactly when it's settled.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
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
const TABLES = ["threat_risk_acceptances", "threat_checklist_progress", "threat_rechecks"];

const RISK = "insert into threat_risk_acceptances (owner, exposure_id, requester, reason, requested_until) values ($1, $2, $1, 'Waiting on the vendor', now() + interval '30 days')";
const TICK = "insert into threat_checklist_progress (owner, exposure_id, item_position, item_text, completed_by) values ($1, $2, 0, 'Rotate the keys', $1)";
const RECHECK = "insert into threat_rechecks (owner, exposure_id, asset_id, requested_by, checks, scan_job_id) values ($1, $2, $3, $1, '{http.banner}', gen_random_uuid())";

describe.skipIf(!DB_TESTS_ENABLED)("Threat Watch fix tracker tables (real Postgres)", () => {
  let db: TestDb;
  const ids: Record<string, { asset: string; exposure: string }> = {};
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);

  beforeAll(async () => {
    db = await createTestDb();
    for (const [id, email] of [[A, "a@ft.test"], [B, "b@ft.test"], [M, "m@ft.test"]]) await q("insert into auth.users (id, email) values ($1, $2)", [id, email]);
    await q("insert into teams (id, name, owner_id) values ('eeeeeeee-0000-0000-0000-0000000000e5', 'A team', $1)", [A]);
    await q("insert into team_members (team_id, user_id) values ('eeeeeeee-0000-0000-0000-0000000000e5', $1)", [M]);
    await q("insert into threats (id, slug, name, status, current_version, published_at) values ($1, 'nemesiis', 'NemesIIS', 'published', 1, now())", [THREAT]);
    for (const owner of [A, B]) {
      const asset = await q("insert into threat_assets (owner, kind, asset_key, label) values ($1, 'web_host', $2, $2) returning id", [owner, `${owner.slice(0, 4)}.test`]);
      const ex = await q(
        "insert into threat_exposures (owner, threat_id, asset_id, verdict, confidence, reason, evidence_hash, catalogue_version, status) values ($1, $2, $3, 'exposed', 'high', 'version_in_range', 'h', 1, 'open') returning id",
        [owner, THREAT, asset.rows[0].id],
      );
      ids[owner] = { asset: asset.rows[0].id, exposure: ex.rows[0].id };
      await q(RISK, [owner, ids[owner].exposure]);
      await q(TICK, [owner, ids[owner].exposure]);
      await q(RECHECK, [owner, ids[owner].exposure, ids[owner].asset]);
    }
  }, 60_000);

  afterAll(async () => {
    await db?.drop();
  });

  it.each(TABLES)("%s: the account and its team read it, nobody else", async (table) => {
    const read = (actor: Actor) => asActor(db, actor, async (c) => (await c.query(`select distinct owner from ${table}`)).rows.map((r) => r.owner));
    expect(await read(asA)).toEqual([A]);
    expect(await read(asM)).toEqual([A]);
    expect(await read(asB)).toEqual([B]);
    expect(await read(anon)).toEqual([]);
    expect((await read(service)).sort()).toEqual([A, B]);
  });

  it.each(TABLES)("%s: no client changes or deletes a row", async (table) => {
    for (const actor of [asA, asM, anon]) {
      await asActor(db, actor, async (c) => {
        const upd = await attempt(c, `update ${table} set owner = owner`);
        expect(upd.ok ? upd.rowCount : 0).toBe(0);
        const del = await attempt(c, `delete from ${table}`);
        expect(del.ok ? del.rowCount : 0).toBe(0);
      });
    }
    expect((await q(`select 1 from ${table}`)).rowCount).toBe(2);
  });

  it("a signed-in owner can't forge an approval, a tick or a recheck", async () => {
    const forged: Array<[string, unknown[]]> = [
      ["insert into threat_risk_acceptances (owner, exposure_id, requester, reason, requested_until, decision, approver, decided_at, expires_at) values ($1, $2, $1, 'Approved by me', now() + interval '30 days', 'approved', $1, now(), now() + interval '30 days')", [A, ids[A].exposure]],
      ["insert into threat_checklist_progress (owner, exposure_id, item_position, item_text) values ($1, $2, 5, 'Forged')", [A, ids[A].exposure]],
      [RECHECK, [A, ids[A].exposure, ids[A].asset]],
    ];
    for (const [sql, params] of forged) {
      const r = await asActor(db, asA, (c) => attempt(c, sql, params));
      expect([r.ok, r.code]).toEqual([false, "42501"]);
    }
  });

  it("allows one undecided request per exposure, and keeps the decided ones", async () => {
    await expect(q(RISK, [A, ids[A].exposure])).rejects.toThrow(/threat_risk_one_pending_idx/);
    const decide = (set: string) => q(`update threat_risk_acceptances set ${set} where exposure_id = $1 and decision is null`, [ids[A].exposure]);
    await expect(decide("decision = 'approved', decided_at = now()")).rejects.toThrow(/threat_risk_approved_expires/);
    await expect(decide("decision = 'approved', decided_at = now(), expires_at = now() + interval '120 days'")).rejects.toThrow(/threat_risk_max_length/);
    await expect(decide("decision = 'rejected'")).rejects.toThrow(/threat_risk_decided_fields/);
    await decide("decision = 'approved', decided_at = now(), expires_at = now() + interval '90 days'");
    await q(RISK, [A, ids[A].exposure]);
    expect((await q("select 1 from threat_risk_acceptances where exposure_id = $1", [ids[A].exposure])).rowCount).toBe(2);
  });

  it("allows one open recheck per asset, settled only with an outcome", async () => {
    const args = [A, ids[A].exposure, ids[A].asset];
    await expect(q(RECHECK, args)).rejects.toThrow(/threat_rechecks_one_open_idx/);
    await expect(q("update threat_rechecks set status = 'settled' where owner = $1", [A])).rejects.toThrow(/threat_rechecks_settled_fields/);
    await expect(q("update threat_rechecks set status = 'settled', outcome = 'clean', settled_at = now() where owner = $1", [A])).rejects.toThrow(/outcome/);
    await q("update threat_rechecks set status = 'settled', outcome = 'couldnt_check', settled_at = now() where owner = $1", [A]);
    await q(RECHECK, args);
    await expect(q(RECHECK.replace("'{http.banner}'", "'{}'"), [B, ids[B].exposure, ids[B].asset])).rejects.toThrow(/checks/);
  });

  it("goes with the exposure", async () => {
    await q("delete from threat_exposures where id = $1", [ids[B].exposure]);
    for (const table of TABLES) expect((await q(`select 1 from ${table} where owner = $1`, [B])).rowCount).toBe(0);
  });
});
