// Migrations 158 and 159 against real Postgres: one trial an account and one a website,
// even when two start at once, one site while it runs, and only the server may start one.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { randomUUID } from "node:crypto";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type TestDb } from "./harness";
import { TRIAL } from "../../src/lib/entitlements";

describe.skipIf(!DB_TESTS_ENABLED)("free trials (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
  const account = async () => {
    const id = randomUUID();
    await q("insert into auth.users (id, email) values ($1, $2)", [id, `${id}@trial.test`]);
    return id;
  };
  const start = async (owner: string, site: string) => (await q("select start_trial($1, $2, 'pro', '2027-01-24') as r", [owner, site])).rows[0].r;
  const plan = async (owner: string) => (await q("select plan, status, source, plan_ends_on::text from subscriptions where owner = $1", [owner])).rows;

  beforeAll(async () => {
    db = await createTestDb();
  }, 120_000);
  afterAll(async () => {
    await db?.drop();
  });

  it("gives an account one trial, and a website one trial", async () => {
    const [ann, bob] = [await account(), await account()];
    expect(await start(ann, "one.test")).toBe("started");
    expect(await plan(ann)).toEqual([{ plan: "pro", status: "active", source: "trial", plan_ends_on: "2027-01-24" }]);
    expect(await start(ann, "two.test")).toBe("had_plan");
    expect(await start(bob, "one.test")).toBe("site_used");
    expect(await plan(bob)).toEqual([]);
    expect(await start(bob, "two.test")).toBe("started");
  });

  it("refuses an account whose plan has ended, and leaves the site free for someone else", async () => {
    const [ann, bob] = [await account(), await account()];
    await q("insert into subscriptions (owner, plan, status) values ($1, 'basic', 'cancelled')", [ann]);
    expect(await start(ann, "three.test")).toBe("had_plan");
    expect(await plan(ann)).toMatchObject([{ plan: "basic", status: "cancelled", source: "stripe" }]);
    expect(await start(bob, "three.test")).toBe("started");
  });

  it("lets only one win when two start at once", async () => {
    const people = await Promise.all([1, 2, 3, 4, 5].map(account));
    const same = await Promise.all(people.map((p) => start(p, "race.test")));
    expect(same.filter((r) => r === "started")).toHaveLength(1);
    const one = await account();
    const twice = await Promise.all([1, 2, 3].map((n) => start(one, `race-${n}.test`)));
    expect(twice.filter((r) => r === "started")).toHaveLength(1);
    expect((await q("select 1 from trials where owner = $1", [one])).rowCount).toBe(1);
  });

  it("covers one site, and the plan's own number once they pay", async () => {
    const ann = await account();
    await start(ann, "four.test");
    const cap = async () => (await q("select monitored_targets_cap($1) as cap", [ann])).rows[0].cap;
    expect(await cap()).toBe(TRIAL.monitoredSites);
    await q("update subscriptions set source = 'stripe' where owner = $1", [ann]);
    expect(await cap()).toBe(3);
    await q("update subscriptions set source = 'trial', status = 'cancelled' where owner = $1", [ann]);
    expect(await cap()).toBe(0);
  });

  it("can't be started or changed by a customer", async () => {
    const ann = await account();
    for (const actor of [{ role: "authenticated" as const, uid: ann }, { role: "anon" as const }]) {
      expect(await asActor(db, actor, (c) => attempt(c, "select start_trial($1, 'five.test', 'pro', '2030-01-01')", [ann]))).toMatchObject({ ok: false, code: "42501" });
    }
    expect(await plan(ann)).toEqual([]);
  });

  it("goes when the account does", async () => {
    const ann = await account();
    await start(ann, "six.test");
    await q("delete from auth.users where id = $1", [ann]);
    expect((await q("select 1 from trials where site = 'six.test'")).rowCount).toBe(0);
  });

  it("isn't given again to a website whose account was deleted, until a year has passed", async () => {
    const ann = await account();
    await start(ann, "seven.test");
    await q("delete from auth.users where id = $1", [ann]);
    const bob = await account();
    expect(await start(bob, "seven.test")).toBe("site_used");
    expect(await plan(bob)).toEqual([]);
    expect(await start(bob, "eight.test")).toBe("started");

    const cat = await account();
    await q("update trial_sites set started_at = now() - interval '366 days' where site_hash = encode(sha256('seven.test'), 'hex')");
    expect(await start(cat, "seven.test")).toBe("started");
    // That trial counts from today, so the next one is refused again.
    await q("delete from auth.users where id = $1", [cat]);
    expect(await start(await account(), "seven.test")).toBe("site_used");
  });

  it("keeps nothing that names the person or shows the website", async () => {
    const ann = await account();
    await start(ann, "nine.test");
    const { rows, fields } = await q("select * from trial_sites where site_hash = encode(sha256('nine.test'), 'hex')");
    expect(fields.map((f: { name: string }) => f.name)).toEqual(["site_hash", "started_at"]);
    expect(rows).toHaveLength(1);
    expect(JSON.stringify(rows)).not.toContain("nine.test");
  });

  it("remembers no website when the trial was refused", async () => {
    const ann = await account();
    await q("insert into subscriptions (owner, plan, status) values ($1, 'basic', 'cancelled')", [ann]);
    expect(await start(ann, "ten.test")).toBe("had_plan");
    expect(await start(await account(), "ten.test")).toBe("started");
  });
});
