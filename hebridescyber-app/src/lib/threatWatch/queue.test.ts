import { describe, expect, it } from "vitest";
import { claimEvalJobs, enqueueEvalJobs, finishEvalJob, finishPatch, jobKey, jobRow, MAX_ATTEMPTS } from "./queue";
import { memoryDb } from "./testDb";

const NOW = "2026-12-14T12:00:00.000Z";

describe("job identity", () => {
  it("keys a job by kind, owner, threat, version and input", () => {
    expect(jobKey({ kind: "owner", owner: "o1", input: "run:x" })).toBe("owner|o1|||run:x");
    expect(jobKey({ kind: "threat_version", threatId: "t1", catalogueVersion: 2 })).toBe("threat_version||t1|2|");
    expect(jobRow({ kind: "owner", owner: "o1" })).toEqual({ kind: "owner", owner: "o1", threat_id: null, catalogue_version: null, input_hash: "", job_key: "owner|o1|||" });
  });
});

describe("enqueueEvalJobs", () => {
  it("queues each job once, however often it is asked", async () => {
    const db = memoryDb();
    const jobs = [{ kind: "owner" as const, owner: "o1", input: "a" }, { kind: "owner" as const, owner: "o1", input: "a" }, { kind: "owner" as const, owner: "o2", input: "a" }];
    expect(await enqueueEvalJobs(db.client, jobs)).toEqual({ ok: true, migrationPending: false });
    expect(await enqueueEvalJobs(db.client, jobs)).toEqual({ ok: true, migrationPending: false });
    expect(db.rows("threat_eval_jobs")).toHaveLength(2);
  });

  it("batches large fan-outs", async () => {
    const db = memoryDb();
    await enqueueEvalJobs(db.client, Array.from({ length: 1200 }, (_, i) => ({ kind: "owner" as const, owner: `o${i}` })));
    expect(db.rows("threat_eval_jobs")).toHaveLength(1200);
  });

  it("is a no-op before the migration and reports other failures", async () => {
    const db = memoryDb();
    db.fail({ table: "threat_eval_jobs", op: "upsert", message: "missing", code: "42P01", once: true });
    expect(await enqueueEvalJobs(db.client, [{ kind: "owner", owner: "o1" }])).toEqual({ ok: true, migrationPending: true });
    db.fail({ table: "threat_eval_jobs", op: "upsert", message: "boom" });
    expect(await enqueueEvalJobs(db.client, [{ kind: "owner", owner: "o1" }])).toEqual({ ok: false, error: "Could not queue Threat Watch jobs: boom" });
  });
});

describe("claim and finish", () => {
  it("claims pending jobs once, and a failed job only after 30 minutes", async () => {
    const db = memoryDb();
    db.setNow(NOW);
    await enqueueEvalJobs(db.client, [{ kind: "owner", owner: "o1" }, { kind: "owner", owner: "o2" }]);
    const first = await claimEvalJobs(db.client, "w1", 10);
    expect(first.map((j) => j.owner).sort()).toEqual(["o1", "o2"]);
    expect(first[0]).toMatchObject({ status: "running", attempts: 1 });
    expect(await claimEvalJobs(db.client, "w2", 10)).toEqual([]);

    expect(await finishEvalJob(db.client, first[0], null, NOW)).toBeNull();
    expect(await finishEvalJob(db.client, first[1], "boom", NOW)).toBeNull();
    expect(db.rows("threat_eval_jobs").map((j) => j.status).sort()).toEqual(["done", "running"]);

    db.setNow("2026-12-14T12:31:00.000Z");
    const retry = await claimEvalJobs(db.client, "w3", 10);
    expect(retry).toHaveLength(1);
    expect(retry[0]).toMatchObject({ attempts: 2, last_error: "boom" });
  });

  it("fails a job for good after the last attempt", () => {
    expect(finishPatch({ attempts: 1 }, null, NOW)).toEqual({ status: "done", last_error: null, finished_at: NOW });
    expect(finishPatch({ attempts: 1 }, "x", NOW)).toEqual({ last_error: "x" });
    expect(finishPatch({ attempts: MAX_ATTEMPTS }, "x", NOW)).toEqual({ status: "failed", last_error: "x", finished_at: NOW });
  });

  it("reports claim and finish failures", async () => {
    const db = memoryDb();
    db.fail({ table: "rpc", op: "claim_threat_eval_jobs", message: "denied" });
    await expect(claimEvalJobs(db.client, "w", 1)).rejects.toThrow("Could not claim Threat Watch jobs: denied");
    db.fail({ table: "threat_eval_jobs", op: "update", message: "boom" });
    expect(await finishEvalJob(db.client, { id: "j1", kind: "owner", owner: "o1", threat_id: null, catalogue_version: null, input_hash: "", attempts: 1 }, null, NOW)).toBe(
      "Could not finish Threat Watch job j1: boom"
    );
  });
});
