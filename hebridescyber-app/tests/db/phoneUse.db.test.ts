// Migration 193 against real Postgres: people counted once each from the sign-ins
// Supabase holds, totals only, and each site's newest scan up to a day.
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type TestDb } from "./harness";

const id = (n: number) => `cccccccc-0000-0000-0000-00000000000${n}`;
const IPHONE = "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 Version/26.0 Mobile/15E148 Safari/604.1";
const ANDROID = "Mozilla/5.0 (Linux; Android 16; K) AppleWebKit/537.36 Chrome/143.0.0.0 Mobile Safari/537.36";
const FIREFOX = "Mozilla/5.0 (Android 16; Mobile; rv:146.0) Gecko/146.0 Firefox/146.0";
const TABLET = "Mozilla/5.0 (Linux; Android 16; SM-X910) AppleWebKit/537.36 Chrome/143.0.0.0 Safari/537.36";
const WINDOWS = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/143.0.0.0 Safari/537.36";

describe.skipIf(!DB_TESTS_ENABLED)("phone use and each site's newest scan (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
  const signIn = (user: number, agent: string | null, created = "1 day", used: string | null = null) =>
    q("insert into auth.sessions (user_id, created_at, refreshed_at, user_agent) values ($1, now() - $2::interval, (now() - $3::interval) at time zone 'utc', $4)", [id(user), created, used, agent]);
  const counted = async () => {
    await q("select count_phone_use()");
    return (await q("select people, on_phone, not_known, phone_alerts from phone_use_weeks")).rows;
  };

  beforeAll(async () => {
    db = await createTestDb();
    for (let n = 1; n <= 8; n++) await q("insert into auth.users (id, email) values ($1, $2)", [id(n), `u${n}@phone.test`]);
    await q("update users set is_admin = true where id = $1", [id(8)]);
  }, 60_000);
  afterAll(async () => {
    await db?.drop();
  });
  beforeEach(async () => {
    await q("delete from auth.sessions");
    await q("delete from phone_use_weeks");
  });

  it("counts each person once, on a phone if any of their sign-ins was", async () => {
    await signIn(1, IPHONE);
    await signIn(1, WINDOWS);
    await signIn(2, ANDROID);
    await signIn(3, FIREFOX);
    await signIn(4, TABLET);
    await signIn(5, "node");
    await signIn(6, null);
    await signIn(6, WINDOWS); // one we could tell is enough
    await signIn(8, IPHONE); // ours
    expect(await counted()).toEqual([{ people: 6, on_phone: 3, not_known: 1, phone_alerts: 0 }]);
  });

  it("goes by when a sign-in was last used, not when it began", async () => {
    await signIn(1, IPHONE, "20 days", "2 days");
    await signIn(2, IPHONE, "20 days", "8 days");
    await signIn(3, IPHONE, "20 days");
    expect(await counted()).toEqual([{ people: 1, on_phone: 1, not_known: 0, phone_alerts: 0 }]);
  });

  it("keeps one count a day: running it again replaces that day's", async () => {
    await signIn(1, IPHONE);
    await counted();
    await signIn(2, WINDOWS);
    expect(await counted()).toEqual([{ people: 2, on_phone: 1, not_known: 0, phone_alerts: 0 }]);
  });

  it("counts people with alerts on a phone, not on a computer, and not ours", async () => {
    const device = (user: number, name: string, n: number) =>
      q("insert into push_devices (owner, session_id, endpoint, p256dh, auth, device) values ($1, gen_random_uuid(), $2, 'k', 'a', $3)", [id(user), `https://push.example/${n}`, name]);
    await device(1, "Safari on iPhone", 1);
    await device(1, "Chrome on Android", 2);
    await device(2, "Chrome on Windows", 3);
    await device(8, "Safari on iPhone", 4);
    expect(await counted()).toEqual([{ people: 0, on_phone: 0, not_known: 0, phone_alerts: 1 }]);
  });

  it("gives every address's newest finished scan up to the end of a day, for that account only", async () => {
    const scan = async (owner: number, url: string, at: string, status = "completed") =>
      (await q("insert into scans (owner, target_url, status, created_at) values ($1, $2, $3, $4) returning id", [id(owner), url, status, at])).rows[0].id;
    await scan(1, "https://a.example", "2026-11-01T00:00:00Z");
    const a = await scan(1, "https://a.example", "2026-11-30T23:59:59.5Z");
    await scan(1, "https://a.example", "2026-12-01T00:00:00Z"); // the day after
    await scan(1, "https://a.example", "2026-11-30T23:59:59.7Z", "failed");
    const b = await scan(1, "https://b.example", "2026-06-01T00:00:00Z");
    await scan(2, "https://c.example", "2026-11-02T00:00:00Z");
    const { rows } = await q("select id, target_url from latest_scans_until($1, '2026-11-30') order by target_url", [id(1)]);
    expect(rows).toEqual([{ id: a, target_url: "https://a.example" }, { id: b, target_url: "https://b.example" }]);
  });

  it("answers nobody but the server", async () => {
    for (const actor of [{ role: "anon" }, { role: "authenticated", uid: id(1) }] as const) {
      const run = (sql: string) => asActor(db, actor, (c) => attempt(c, sql));
      expect(await run("select count_phone_use()")).toMatchObject({ ok: false, code: "42501" });
      expect(await run("select * from phone_use_weeks")).toMatchObject({ ok: false, code: "42501" });
      expect(await run(`select * from latest_scans_until('${id(1)}', '2026-11-30')`)).toMatchObject({ ok: false, code: "42501" });
    }
    expect(await asActor(db, { role: "service_role" }, (c) => attempt(c, "select count_phone_use()"))).toMatchObject({ ok: true });
    expect(await asActor(db, { role: "service_role" }, (c) => attempt(c, "select * from phone_use_weeks"))).toMatchObject({ ok: true });
  });
});
