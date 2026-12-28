import { afterEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { loadSourceFreshness } from "./sourceFreshness";
import { memoryDb } from "./testDb";

const NOW = new Date("2026-12-24T12:00:00Z");
afterEach(() => {
  vi.restoreAllMocks();
});

describe("loadSourceFreshness", () => {
  it("dates each source by its last run that worked, and calls 12 hours late", async () => {
    const db = memoryDb({
      threat_watch_runs: [
        { job: "exploited_list", last_success_at: "2026-12-24T09:00:00Z", last_error: "CISA timed out" },
        { job: "engine", last_success_at: "2026-12-24T00:00:00Z", last_error: null },
      ],
    });
    expect(await loadSourceFreshness(db.client, NOW)).toEqual([
      { key: "exploited", at: "2026-12-24T09:00:00Z", state: "fresh" },
      { key: "vendors", at: null, state: "late" },
      { key: "answers", at: "2026-12-24T00:00:00Z", state: "late" },
    ]);
  });

  it("is unknown, not late or fresh, when the record can't be read", async () => {
    vi.spyOn(console, "error").mockImplementation(() => undefined);
    const q: Record<string, unknown> = {};
    for (const m of ["select", "eq"]) q[m] = () => q;
    q.maybeSingle = async () => ({ data: null, error: { message: "down" } });
    const states = (await loadSourceFreshness({ from: () => q } as unknown as SupabaseClient, NOW)).map((s) => s.state);
    expect(states).toEqual(["unknown", "unknown", "unknown"]);
  });
});
