// Migration 132 against real Postgres: one start per turn, and a signature the
// site accepts. pg_net and Vault are Supabase's, so both are stood in for here.
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { verifySignatureHeader } from "../../src/lib/webhooks";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type TestDb } from "./harness";

const T1 = "2026-12-25T10:00:00Z";
const T2 = "2026-12-25T10:10:00Z";
const SECRET = "k".repeat(48);

describe.skipIf(!DB_TESTS_ENABLED)("the job clock (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
  const claim = async (slot: string) => (await q("select claim_clock_job('uptime.yml', $1) as ok", [slot])).rows[0].ok as boolean;

  beforeAll(async () => {
    db = await createTestDb();
  }, 60_000);
  afterAll(async () => {
    await db?.drop();
  });
  beforeEach(async () => {
    await q("delete from job_clock");
  });

  it("gives a turn to one caller, however many ask at once", async () => {
    for (const slot of [T1, T2]) {
      const won = await Promise.all(Array.from({ length: 8 }, () => claim(slot)));
      expect(won.filter(Boolean)).toHaveLength(1);
    }
    expect((await q("select count(*)::int n from job_clock")).rows[0].n).toBe(1);
  });

  it("never goes back to an earlier turn", async () => {
    await claim(T2);
    await q("update job_clock set claimed_at = now() - interval '1 hour'");
    expect(await claim(T1)).toBe(false);
  });

  it("offers a turn again only if it never started, after 90 seconds", async () => {
    await claim(T1);
    expect(await claim(T1)).toBe(false);
    await q("update job_clock set claimed_at = now() - interval '90 seconds'");
    expect(await claim(T1)).toBe(true);
    await q("update job_clock set claimed_at = now() - interval '1 hour', started_at = now()");
    expect(await claim(T1)).toBe(false);
    expect(await claim(T2)).toBe(true);
    expect((await q("select started_at from job_clock")).rows[0].started_at).toBeNull();
  });

  it("is closed to customers", async () => {
    for (const actor of [{ role: "anon" }, { role: "authenticated", uid: "aaaaaaaa-0000-0000-0000-0000000000a1" }] as const) {
      expect(await asActor(db, actor, (c) => attempt(c, "select claim_clock_job('uptime.yml', now())"))).toMatchObject({ ok: false, code: "42501" });
      expect(await asActor(db, actor, (c) => attempt(c, "select job_clock_tick()"))).toMatchObject({ ok: false, code: "42501" });
      expect((await asActor(db, actor, (c) => attempt(c, "select * from job_clock"))).rows ?? []).toEqual([]);
    }
    expect(await asActor(db, { role: "service_role" }, (c) => attempt(c, "select job_clock_tick()"))).toMatchObject({ ok: false, code: "42501" });
  });

  it("sends a call the site accepts, without the secret in it", async () => {
    await q(`create extension pgcrypto schema extensions; create schema vault; create table vault.decrypted_secrets (name text, decrypted_secret text);
      create schema net; create table net.sent (url text, body jsonb, headers jsonb, ms int);
      create function net.http_post(url text, body jsonb default '{}', params jsonb default '{}', headers jsonb default '{}', timeout_milliseconds int default 5000)
        returns bigint language sql as 'insert into net.sent values (url, body, headers, timeout_milliseconds); select 1::bigint';`);
    await expect(q("select job_clock_tick()")).rejects.toThrow(/job_clock_secret/);
    await q("insert into vault.decrypted_secrets values ('job_clock_secret', $1)", [SECRET]);
    await q("select job_clock_tick()");
    const { rows } = await q("select * from net.sent");
    expect(rows).toHaveLength(1);
    expect(rows[0].url).toBe("https://www.hebridescyber.co.uk/api/clock/tick");
    expect(rows[0].headers["Content-Type"]).toBe("application/json");
    expect(verifySignatureHeader(SECRET, "job-clock", rows[0].headers["X-Clock-Signature"])).toBe(true);
    expect(JSON.stringify(rows[0])).not.toContain(SECRET);
  });
});
