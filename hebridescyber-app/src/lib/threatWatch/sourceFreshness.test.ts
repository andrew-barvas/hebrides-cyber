import { afterEach, describe, expect, it, vi } from "vitest";
import type { SupabaseClient } from "@supabase/supabase-js";
import { lateEmail, loadRunHealth, loadSourceFreshness, type RunHealth } from "./sourceFreshness";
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

describe("loadRunHealth", () => {
  const runs = [
    { job: "exploited_list", last_success_at: "2026-12-24T09:00:00Z", last_error: "CISA timed out" },
    { job: "vendor_advisories", last_success_at: "2026-12-23T09:00:00Z", last_error: "NCSC: HTTP 503" },
    { job: "engine", last_success_at: "2026-12-24T11:00:00Z", last_error: null },
  ];

  it("says for each source when it last worked, whether that is late, and what went wrong last", async () => {
    const health = await loadRunHealth(memoryDb({ threat_watch_runs: runs }).client, NOW);
    expect(health?.map((h) => [h.key, h.stale, h.lastError])).toEqual([
      ["exploited", false, "CISA timed out"],
      ["vendors", true, "NCSC: HTTP 503"],
      ["answers", false, null],
    ]);
    expect(health?.[1].message).toBe("The vendor advisories check last completed a run 27 hours ago (limit 12).");
  });

  it("leaves out the advisories while they are switched off, and only then", async () => {
    const withSwitch = (disabled: boolean) => memoryDb({ threat_watch_runs: runs, tool_kill_switches: [{ tool_name: "threat_watch.advisory_seed", disabled }] }).client;
    expect((await loadRunHealth(withSwitch(true), NOW))?.map((h) => h.key)).toEqual(["exploited", "answers"]);
    expect((await loadRunHealth(withSwitch(false), NOW))?.map((h) => h.key)).toEqual(["exploited", "vendors", "answers"]);
  });

  const answering = (runsAnswer: unknown) => {
    const from = (table: string) => {
      const q: Record<string, unknown> = {};
      for (const m of ["select", "eq"]) q[m] = () => q;
      q.in = async () => ({ data: [], error: null });
      q.maybeSingle = async () => (table === "threat_watch_runs" ? { data: null, error: runsAnswer } : { data: null, error: null });
      return q;
    };
    return { from } as unknown as SupabaseClient;
  };

  it("is null before the migration, and fails when the record can't be read", async () => {
    expect(await loadRunHealth(answering({ code: "42P01", message: 'relation "threat_watch_runs" does not exist' }), NOW)).toBeNull();
    await expect(loadRunHealth(answering({ message: "down" }), NOW)).rejects.toThrow("down");
  });
});

describe("lateEmail", () => {
  const run = (key: RunHealth["key"], stale: boolean, lastError: string | null = null): RunHealth => ({ key, stale, lastError, message: `${key} message.`, lastSuccessAt: null, hoursSince: null });

  it("is nothing when every source is on time, even if the last try failed", () => {
    expect(lateEmail([run("exploited", false, "one bad try"), run("answers", false)])).toBeNull();
  });

  it("names only what is late, with its last error made safe", () => {
    const mail = lateEmail([run("exploited", false), run("vendors", true, "got <html>")]);
    expect(mail?.subject).toBe("Threat Watch: vendor advisories not read for over 12 hours");
    expect(mail?.html).toContain("vendors message.");
    expect(mail?.html).toContain("got &lt;html&gt;");
    expect(mail?.html).not.toContain("exploited message.");
  });

  it("leads with the engine when that has stopped", () => {
    const mail = lateEmail([run("exploited", true), run("answers", true)]);
    expect(mail?.subject).toBe("Threat Watch engine hasn't run for over 12 hours");
    expect(mail?.html).toContain("exploited message.");
  });
});
