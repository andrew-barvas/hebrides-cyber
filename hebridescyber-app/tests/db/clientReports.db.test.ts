// Migration 168 on a real Postgres: what the database itself refuses.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";

const ANN = "00000000-0000-4000-8000-0000000000a1";
const BOB = "00000000-0000-4000-8000-0000000000b1";

describe.skipIf(!DB_TESTS_ENABLED)("client reports (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, params: unknown[] = []) => db.pool.query(sql, params);
  const client = async (owner: string, name: string) => (await q("insert into clients (owner, name) values ($1, $2) returning id", [owner, name])).rows[0].id as string;
  const schedule = (owner: string, kind: string, clientId: string | null) => q("insert into scheduled_reports (owner, kind, client_id, frequency, recipients) values ($1, $2, $3, 'monthly', '{a@x.test}')", [owner, kind, clientId]);

  beforeAll(async () => {
    db = await createTestDb();
    await q("insert into auth.users (id, email) values ($1, 'ann@example.test'), ($2, 'bob@example.test')", [ANN, BOB]);
  }, 120_000);
  afterAll(async () => {
    await db?.drop();
  });

  it("keeps one a client, which names that account's own client", async () => {
    const mine = await client(ANN, "Bakery");
    const theirs = await client(BOB, "Garage");
    await schedule(ANN, "client", mine);
    await expect(schedule(ANN, "client", mine)).rejects.toMatchObject({ code: "23505" });
    await expect(schedule(ANN, "client", theirs)).rejects.toMatchObject({ code: "23503" });
    await expect(schedule(ANN, "client", null)).rejects.toMatchObject({ code: "23514" });
    await expect(schedule(ANN, "scan", mine)).rejects.toMatchObject({ code: "23514" });
    await schedule(ANN, "scan", null);
  });

  it("goes when the client is deleted, and nothing else does", async () => {
    await q("delete from clients where owner = $1", [ANN]);
    expect((await q("select kind from scheduled_reports where owner = $1", [ANN])).rows).toEqual([{ kind: "scan" }]);
  });
});
