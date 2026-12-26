// The dependable clock (PL-05, docs/WORKFLOWS.md "The job clock").
//
// GitHub starts this repository's scheduled runs only a few times a day,
// whatever their cron says, but it starts a dispatched run at once. So the
// database's own scheduler (pg_cron) calls POST /api/clock/tick every two
// minutes, and this starts whichever workflows are due. GitHub's schedule stays
// on as the fallback.
//
// Every workflow here must be safe to run twice: a start that timed out may
// have worked, and is tried again.
import type { SupabaseClient } from "@supabase/supabase-js";

export type ClockJob = {
  /** File name under .github/workflows. */
  workflow: string;
  /** Due every this many minutes from midnight UTC... */
  everyMinutes: number;
  /** ...at this many minutes past. Matches the workflow's own cron (tested). */
  offsetMinutes: number;
  /** Started only when this environment variable is "true": the workflow has the same switch. */
  onlyIf?: string;
};

export const CLOCK_JOBS: ClockJob[] = [
  { workflow: "uptime.yml", everyMinutes: 30, offsetMinutes: 0 },
  { workflow: "webhook-deliveries.yml", everyMinutes: 30, offsetMinutes: 0, onlyIf: "THREAT_WATCH_ENABLED" },
  { workflow: "uptime-sync.yml", everyMinutes: 30, offsetMinutes: 0 },
  { workflow: "phishing-jobs.yml", everyMinutes: 15, offsetMinutes: 0, onlyIf: "PHISHING_ENABLED" },
  { workflow: "publish-scheduled-posts.yml", everyMinutes: 180, offsetMinutes: 12 },
  { workflow: "scheduled-reports.yml", everyMinutes: 60, offsetMinutes: 15 },
  { workflow: "device-inventory-match.yml", everyMinutes: 60, offsetMinutes: 17 },
  { workflow: "scan-windows.yml", everyMinutes: 60, offsetMinutes: 41 },
  { workflow: "easm-discovery.yml", everyMinutes: 360, offsetMinutes: 25 },
  { workflow: "emerging-threats.yml", everyMinutes: 360, offsetMinutes: 40 },
  { workflow: "scheduled-scans.yml", everyMinutes: 1440, offsetMinutes: 180 },
];

/** What a tick signs, with the time (webhooks.ts's signature format). Migration 132 signs the same. */
export const CLOCK_MESSAGE = "job-clock";

/** The most recent time a job was due, `now` included. */
export function latestSlot(job: ClockJob, now: Date): Date {
  const every = job.everyMinutes * 60_000;
  const offset = job.offsetMinutes * 60_000;
  return new Date(Math.floor((now.getTime() - offset) / every) * every + offset);
}

export type ClockStore = {
  /** True for the one caller that may start this turn. Throws if it can't be decided. */
  claim(workflow: string, slot: Date): Promise<boolean>;
  started(workflow: string, slot: Date): Promise<void>;
};

export function clockStore(db: SupabaseClient): ClockStore {
  return {
    async claim(workflow, slot) {
      const { data, error } = await db.rpc("claim_clock_job", { p_workflow: workflow, p_slot: slot.toISOString() });
      if (error) throw new Error(error.message);
      return data === true;
    },
    async started(workflow, slot) {
      const { error } = await db.from("job_clock").update({ started_at: new Date().toISOString() }).eq("workflow", workflow).eq("slot", slot.toISOString());
      if (error) throw new Error(error.message);
    },
  };
}

export type TickResult = { started: string[]; failed: string[] };

/** Start every job whose latest turn nobody has started. Missed turns are not made up one by one. */
export async function runClockTick(opts: {
  store: ClockStore;
  dispatch: (workflow: string) => Promise<boolean>;
  now?: Date;
  jobs?: ClockJob[];
  env?: Record<string, string | undefined>;
}): Promise<TickResult> {
  const { store, dispatch, now = new Date(), jobs = CLOCK_JOBS, env = process.env } = opts;
  const outcomes = await Promise.all(
    jobs
      .filter((job) => !job.onlyIf || env[job.onlyIf] === "true")
      .map(async (job) => {
        const slot = latestSlot(job, now);
        try {
          if (!(await store.claim(job.workflow, slot))) return null;
          if (!(await dispatch(job.workflow))) return { workflow: job.workflow, ok: false };
          await store.started(job.workflow, slot);
          return { workflow: job.workflow, ok: true };
        } catch (err) {
          console.error(`[jobClock] ${job.workflow}:`, (err as Error).message);
          return { workflow: job.workflow, ok: false };
        }
      }),
  );
  const names = (ok: boolean) => outcomes.flatMap((o) => (o && o.ok === ok ? [o.workflow] : []));
  return { started: names(true), failed: names(false) };
}
