import { describe, expect, it } from "vitest";
import { applyThreatWatchRetention } from "./retention";
import { memoryDb } from "./testDb";

const NOW = new Date("2026-12-14T00:00:00.000Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();

describe("applyThreatWatchRetention", () => {
  it("deletes finished jobs after 14 days and closed exposures after 365, keeping the rest", async () => {
    const db = memoryDb({
      threat_eval_jobs: [
        { id: "j-old-done", status: "done", finished_at: daysAgo(15) },
        { id: "j-old-failed", status: "failed", finished_at: daysAgo(30) },
        { id: "j-recent", status: "done", finished_at: daysAgo(2) },
        { id: "j-running", status: "running", finished_at: null },
      ],
      threat_exposures: [
        { id: "e-fixed-old", status: "verified_fixed", last_changed_at: daysAgo(400) },
        { id: "e-gone-old", status: "no_longer_seen", last_changed_at: daysAgo(366) },
        { id: "e-fixed-recent", status: "verified_fixed", last_changed_at: daysAgo(10) },
        { id: "e-open-old", status: "open", last_changed_at: daysAgo(500) },
        { id: "e-baseline", status: null, last_changed_at: daysAgo(500) },
      ],
    });
    expect(await applyThreatWatchRetention(db.client, NOW)).toEqual({ jobsDeleted: 2, exposuresDeleted: 2, deliveriesDeleted: 0, viewsDeleted: 0, errors: [] });
    expect(db.rows("threat_eval_jobs").map((r) => r.id)).toEqual(["j-recent", "j-running"]);
    expect(db.rows("threat_exposures").map((r) => r.id)).toEqual(["e-fixed-recent", "e-open-old", "e-baseline"]);
  });

  it("is a no-op before the migrations, and reports other failures", async () => {
    const missing = memoryDb();
    missing.fail({ table: "threat_eval_jobs", op: "delete", message: "missing", code: "42P01" });
    missing.fail({ table: "threat_exposures", op: "delete", message: "missing", code: "42P01" });
    expect(await applyThreatWatchRetention(missing.client, NOW)).toEqual({ jobsDeleted: 0, exposuresDeleted: 0, deliveriesDeleted: 0, viewsDeleted: 0, errors: [] });
    const broken = memoryDb();
    broken.fail({ table: "threat_eval_jobs", op: "delete", message: "boom" });
    broken.fail({ table: "threat_exposures", op: "delete", message: "bang" });
    expect((await applyThreatWatchRetention(broken.client, NOW)).errors).toEqual(["threat_eval_jobs cleanup failed: boom", "threat_exposures cleanup failed: bang"]);
  });
});
