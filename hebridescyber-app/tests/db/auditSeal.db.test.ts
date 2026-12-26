// The activity log's fingerprints, seals and check (migration 150) on real
// Postgres: what the triggers refuse, and what the check still sees when
// someone with the owner's rights gets past them.
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";

const ANN = "aaaaaaaa-0000-4000-8000-000000000150";

describe.skipIf(!DB_TESTS_ENABLED)("activity log seal (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
  const seal = async () => (await q("select public.seal_audit_log() as n")).rows[0].n as number;
  const check = async (copy?: { day: string; seal: string }) => (await q("select public.check_audit_log($1, $2) as r", [copy?.day ?? null, copy?.seal ?? null])).rows[0].r as { sealed_through: string | null; seal: string | null; problems: Array<{ kind: string; day: string }> };
  const kinds = async () => (await check()).problems.map((p) => p.kind);
  /** An entry `days` ago, at midday UTC. */
  const entry = async (days: number, note = "x") =>
    (await q("insert into audit_logs (owner, actor, actor_email, action, metadata, created_at) values ($1, $1, 'ann@seal.test', 'webhook.created', jsonb_build_object('note', $2::text), date_trunc('day', now() at time zone 'UTC') at time zone 'UTC' - $3 * interval '1 day' + interval '12 hours') returning id", [ANN, note, days])).rows[0].id as string;
  /** Somebody with the database owner's rights, working round the triggers. */
  const behindTheTriggers = async (table: string, sql: string, p: unknown[] = []) => {
    await q(`alter table ${table} disable trigger user`);
    await q(sql, p);
    await q(`alter table ${table} enable trigger user`);
  };

  beforeAll(async () => {
    db = await createTestDb();
  });
  afterAll(async () => {
    await db?.drop();
  });
  beforeEach(async () => {
    await q("truncate audit_logs, audit_log_seals, audit_log_check, audit_log_explained");
    await q("delete from auth.users");
    await q("insert into auth.users (id, email) values ($1, 'ann@seal.test')", [ANN]);
  });

  it("refuses to edit an entry, or to delete one inside its 12 months", async () => {
    const id = await entry(3);
    await expect(q("update audit_logs set metadata = null where id = $1", [id])).rejects.toThrow(/can't be edited/);
    await expect(q("update audit_logs set action = 'other.thing' where id = $1", [id])).rejects.toThrow(/can't be edited/);
    await expect(q("update audit_logs set entry_hash = repeat('a', 64) where id = $1", [id])).rejects.toThrow(/can't be edited/);
    await expect(q("delete from audit_logs where id = $1", [id])).rejects.toThrow(/12 months/);
    const old = await entry(366);
    expect((await q("delete from audit_logs where id = $1", [old])).rowCount).toBe(1);
  });

  it("works out the fingerprint itself, whatever the writer sends", async () => {
    const { rows } = await q("insert into audit_logs (action, entry_hash, redacted_at) values ('scan.started', 'mine', now()) returning entry_hash, redacted_at");
    expect(rows[0].entry_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(rows[0].redacted_at).toBeNull();
  });

  it("seals each finished day once, quiet days too, and today not yet", async () => {
    await entry(3);
    await entry(1);
    await entry(0);
    expect(await seal()).toBe(3);
    expect(await seal()).toBe(0);
    expect((await q("select entries from audit_log_seals order by day")).rows.map((r) => r.entries)).toEqual([1, 0, 1]);
    const answer = await check();
    expect(answer.problems).toEqual([]);
    expect(answer.seal).toMatch(/^[0-9a-f]{64}$/);
    expect((await q("select ok, sealed_through::text as through from audit_log_check")).rows).toEqual([{ ok: true, through: answer.sealed_through }]);
    await expect(q("update audit_log_seals set entries = 9")).rejects.toThrow(/can't be changed/);
    await expect(q("delete from audit_log_seals")).rejects.toThrow(/can't be changed/);
  });

  it("has nothing to say about an empty log", async () => {
    expect(await seal()).toBe(0);
    expect(await check()).toEqual({ sealed_through: null, seal: null, problems: [], explained: 0, redacted: 0 });
  });

  it("sees an edit made round the triggers, today's as well", async () => {
    const id = await entry(2);
    const today = await entry(0);
    await seal();
    await behindTheTriggers("audit_logs", "update audit_logs set metadata = '{}' where id = any($1::uuid[])", [[id, today]]);
    const { problems } = await check();
    expect(problems.map((p) => p.kind)).toEqual(["entry", "entry"]);
    expect((await q("select ok from audit_log_check")).rows).toEqual([{ ok: false }]);

    // Marking it as an erased person's entry doesn't hide it.
    await behindTheTriggers("audit_logs", "update audit_logs set redacted_at = now()");
    expect(await kinds()).toEqual(["entry", "entry"]);
  });

  it("lets an erasure remove things, never write something else", async () => {
    const id = await entry(2, "ann@seal.test did it");
    const c = await db.pool.connect();
    const attempt = async (set: string) => {
      await c.query("begin");
      await c.query("set local hebrides.erasing = 'on'");
      const result = await c.query(`update audit_logs set ${set} where id = $1`, [id]).then(() => "allowed", () => "refused");
      await c.query("rollback");
      return result;
    };
    try {
      expect(await attempt(`metadata = '{"note": "[erased] did it"}'`)).toBe("allowed");
      expect(await attempt("metadata = null, actor = null, owner = null, actor_email = null")).toBe("allowed");
      expect(await attempt(`metadata = '{"note": "somebody else did it"}'`)).toBe("refused");
      expect(await attempt("actor = gen_random_uuid()")).toBe("refused");
      expect(await attempt("actor_email = 'bob@seal.test'")).toBe("refused");
      expect(await attempt("target = '[erased]'")).toBe("refused"); // there was none
      expect(await attempt("action = 'other.thing', metadata = null")).toBe("refused");
    } finally {
      c.release();
    }
  });

  it("sees a day rebuilt from an altered log, from the copy kept outside", async () => {
    const id = await entry(1);
    await entry(1, "y");
    await seal();
    const kept = await check();
    const copy = { day: kept.sealed_through!, seal: kept.seal! };
    expect((await check(copy)).problems).toEqual([]);
    await behindTheTriggers("audit_logs", "delete from audit_logs where id = $1", [id]);
    await behindTheTriggers("audit_log_seals", "delete from audit_log_seals");
    await seal();
    expect((await check()).problems).toEqual([]); // from the inside it looks fine
    expect((await check(copy)).problems).toEqual([{ kind: "copy", day: copy.day }]);
  });

  it("stops reporting a problem once it has been looked into, and still reports the next", async () => {
    const id = await entry(3);
    const other = await entry(2);
    await seal();
    await behindTheTriggers("audit_logs", "update audit_logs set metadata = '{}' where id = $1", [id]);
    const { problems } = await check();
    await q("insert into audit_log_explained (kind, day, note) values ('entry', $1, 'Changed by hand while testing')", [problems[0].day]);
    expect((await check()).problems).toEqual([]);
    expect((await q("select ok, explained from audit_log_check")).rows).toEqual([{ ok: true, explained: 1 }]);
    await behindTheTriggers("audit_logs", "update audit_logs set metadata = '{}' where id = $1", [other]);
    expect(await kinds()).toEqual(["entry"]);
  });

  it("seals a long history in parts", async () => {
    await entry(40);
    expect(await seal()).toBe(31);
    expect(await seal()).toBe(9);
    expect(await seal()).toBe(0);
    expect(await kinds()).toEqual([]);
  });

  it("sees an entry removed, slipped in, or edited with its fingerprint redone", async () => {
    const id = await entry(2);
    await entry(2, "y");
    await seal();
    await behindTheTriggers("audit_logs", "delete from audit_logs where id = $1", [id]);
    expect(await kinds()).toEqual(["day"]);

    await q("truncate audit_logs, audit_log_seals");
    await entry(2);
    await seal();
    await entry(2, "late");
    expect(await kinds()).toEqual(["day"]);

    await q("truncate audit_logs, audit_log_seals");
    const redone = await entry(2);
    await seal();
    await behindTheTriggers("audit_logs", "update audit_logs set metadata = '{}' where id = $1", [redone]);
    await behindTheTriggers("audit_logs", "update audit_logs a set entry_hash = public.audit_entry_hash(a) where a.id = $1", [redone]);
    expect(await kinds()).toEqual(["day"]);
  });

  it("sees a seal rewritten or taken out", async () => {
    for (const d of [4, 3, 2, 1]) await entry(d);
    await seal();
    await behindTheTriggers("audit_log_seals", "update audit_log_seals set seal = repeat('0', 64) where day = (select min(day) + 1 from audit_log_seals)");
    // The rewritten one, and the next, which was built on the old one.
    expect(await kinds()).toEqual(["chain", "chain"]);

    await q("truncate audit_log_seals");
    await seal();
    await behindTheTriggers("audit_log_seals", "delete from audit_log_seals where day = (select min(day) + 1 from audit_log_seals)");
    expect(await kinds()).toEqual(["chain"]);
  });

  it("lets a person be erased, marks the entry, and still passes", async () => {
    const id = await entry(2);
    const kept = (await q("select entry_hash from audit_logs where id = $1", [id])).rows[0].entry_hash;
    await seal();
    await q("delete from auth.users where id = $1", [ANN]);
    expect((await q("select public.clear_audit_identity($1, 'ann@seal.test', true) as n", [ANN])).rows[0].n).toBe(1);
    const row = (await q("select actor, actor_email, owner, metadata, entry_salt, entry_hash, redacted_at is not null as marked from audit_logs where id = $1", [id])).rows[0];
    expect(row).toEqual({ actor: null, actor_email: null, owner: null, metadata: null, entry_salt: null, entry_hash: kept, marked: true });
    expect(await check()).toMatchObject({ problems: [], redacted: 1 });
    await behindTheTriggers("audit_logs", "update audit_logs set metadata = '{}' where id = $1", [id]);
    expect(await kinds()).toEqual(["entry"]);
    // The way through closes again behind it, in the same transaction too.
    const c = await db.pool.connect();
    try {
      await c.query("begin");
      await c.query("select public.clear_audit_identity($1, null, true)", [ANN]);
      await expect(c.query("update audit_logs set resource_id = 'z' where id = $1", [id])).rejects.toThrow(/can't be edited/);
    } finally {
      await c.query("rollback");
      c.release();
    }
  });

  it("gives the same fingerprint whatever the session's time zone and date style", async () => {
    await entry(2);
    await seal();
    const c = await db.pool.connect();
    try {
      await c.query("set timezone = 'Asia/Tokyo'");
      await c.query("set datestyle = 'German'");
      expect((await c.query("select public.check_audit_log() -> 'problems' as p")).rows[0].p).toEqual([]);
    } finally {
      await c.query("reset all");
      c.release();
    }
  });
});
