// How punctual the clock jobs were over the last days (PL-05). The aim is 95%
// of turns started within five minutes, for a week. Reads GitHub's run history,
// writes nothing.
//
//   GITHUB_TOKEN=... npx tsx src/scripts/measure-job-clock.ts [--days 7]
//
// Any token that can read a public repository's Actions will do. A job that is
// switched off shows as "off" and isn't counted.
import { CLOCK_JOBS } from "../lib/jobClock";
import { punctuality, type JobRun } from "../lib/jobPunctuality";

const REPO = process.env.GITHUB_REPOSITORY ?? "andrew-barvas/hebrides-cyber";
const PAGE = 100;

type ApiRun = { created_at: string; run_started_at: string; conclusion: string | null; run_attempt: number };

/** One day's runs of a workflow. GitHub lists at most 1,000 results for a search, hence a day at a time. */
async function runsOn(workflow: string, event: string, day: string): Promise<JobRun[]> {
  const out: JobRun[] = [];
  for (let page = 1; ; page++) {
    const res = await fetch(`https://api.github.com/repos/${REPO}/actions/workflows/${workflow}/runs?event=${event}&created=${day}&per_page=${PAGE}&page=${page}`, {
      headers: { Authorization: `Bearer ${process.env.GITHUB_TOKEN}`, Accept: "application/vnd.github+json", "User-Agent": "job-clock" },
      signal: AbortSignal.timeout(20_000),
    });
    if (!res.ok) throw new Error(`GitHub answered ${res.status} for ${workflow}`);
    const runs = ((await res.json()) as { workflow_runs: ApiRun[] }).workflow_runs;
    // A re-run moves run_started_at, so a retried run counts from when it was created.
    out.push(...runs.map((r) => ({ startedAt: new Date(r.run_attempt > 1 ? r.created_at : r.run_started_at), conclusion: r.conclusion })));
    if (runs.length < PAGE) return out;
  }
}

async function main() {
  if (!process.env.GITHUB_TOKEN) throw new Error("GITHUB_TOKEN is required");
  const flag = process.argv.indexOf("--days");
  const days = flag === -1 ? 7 : Number(process.argv[flag + 1]);
  if (!Number.isInteger(days) || days < 1 || days > 30) throw new Error("--days takes a whole number from 1 to 30");
  // Stop five minutes ago: a turn just now may still start on time.
  const to = new Date(Date.now() - 5 * 60_000);
  const from = new Date(to.getTime() - days * 86_400_000);
  const dates: string[] = [];
  for (let t = Date.parse(from.toISOString().slice(0, 10)); t <= Date.now(); t += 86_400_000) dates.push(new Date(t).toISOString().slice(0, 10));

  let due = 0;
  let onTime = 0;
  console.log(`Turns started within five minutes, ${from.toISOString().slice(0, 16)}Z to ${to.toISOString().slice(0, 16)}Z\n`);
  for (const job of CLOCK_JOBS) {
    const runs = (await Promise.all(dates.flatMap((d) => ["schedule", "workflow_dispatch"].map((event) => runsOn(job.workflow, event, d))))).flat();
    const name = job.workflow.padEnd(30);
    if (runs.length > 0 && runs.every((r) => r.conclusion === "skipped")) {
      console.log(`${name} off`);
      continue;
    }
    const p = punctuality(job, runs, from, to);
    due += p.due;
    onTime += p.onTime;
    console.log(`${name} ${p.onTime} of ${p.due} (${Math.round((100 * p.onTime) / p.due)}%), longest gap ${(p.longestGapMinutes / 60).toFixed(1)} hours`);
  }
  const share = (100 * onTime) / due;
  console.log(`\nAll jobs: ${onTime} of ${due} (${share.toFixed(1)}%). The aim is 95% over 7 days${days >= 7 && share >= 95 ? ": met." : "."}`);
}

main().catch((err) => {
  console.error("measure-job-clock failed:", (err as Error).message);
  process.exit(1);
});
