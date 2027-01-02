// @vitest-environment node
// The supplier register and Word questionnaires (migration 217) against real Postgres.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, createTestDb, type TestDb } from "./harness";

const ANN = "aaaaaaaa-0000-0000-0000-0000000000f2";

describe.skipIf(!DB_TESTS_ENABLED)("suppliers and Word questionnaires (real Postgres)", () => {
  let db: TestDb;
  const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);

  beforeAll(async () => {
    db = await createTestDb();
    await q("insert into auth.users (id, email) values ($1, 'ann@example.test')", [ANN]);
  });
  afterAll(async () => {
    await db?.drop();
  });

  it("works out the next review, to the end of a shorter month", async () => {
    const next = async (reviewed: string | null, months: number | null) =>
      (await q("insert into suppliers (owner, name, last_reviewed_on, review_every_months) values ($1, 'Acme', $2, $3) returning next_review_on::text as on", [ANN, reviewed, months])).rows[0].on;
    expect(await next("2026-08-31", 6)).toBe("2027-02-28");
    expect(await next("2026-01-15", 12)).toBe("2027-01-15");
    expect(await next(null, 12)).toBeNull();
    expect(await next("2026-01-15", null)).toBeNull();
  });

  it("refuses what the form never sends", async () => {
    await expect(q("insert into suppliers (owner, name) values ($1, '  ')", [ANN])).rejects.toThrow("name_check");
    await expect(q("insert into suppliers (owner, name, reaches) values ($1, 'A', '{everything}')", [ANN])).rejects.toThrow("reaches_check");
    await expect(q("insert into suppliers (owner, name, importance) values ($1, 'A', 'vital')", [ANN])).rejects.toThrow("importance_check");
  });

  it("keeps the longest certificate list the form allows", async () => {
    const most = JSON.stringify(Array.from({ length: 10 }, () => ({ name: "é".repeat(80), expiresOn: "2027-01-01" })));
    await q("insert into suppliers (owner, name, certificates) values ($1, 'A', $2)", [ANN, most]);
  });

  it("takes a questionnaire from a Word file, and no other new kind", async () => {
    const add = (format: string) => q("insert into questionnaires (owner, name, source_format, question_column) values ($1, 'x', $2, 0)", [ANN, format]);
    for (const f of ["xlsx", "csv", "docx"]) await add(f);
    await expect(add("pdf")).rejects.toThrow("source_format_check");
  });
});
