// Notices when a scheduled workflow stops succeeding, and keeps one GitHub
// issue (label `scheduled-jobs`) saying which. Run by
// .github/workflows/schedule-watchdog.yml. GitHub's own failure email goes to
// one person and says nothing about a run that never started; this covers both.
//
// Reads run history only. It is plain JavaScript with no packages, so the
// workflow needs no install. The issue is public: it names workflows, never
// customers, and quotes no log.
//
//   GITHUB_TOKEN=... GITHUB_REPOSITORY=owner/repo node src/scripts/check-scheduled-jobs.mjs [--dry-run]
import { pathToFileURL } from "node:url";

const DAY = 24;
/**
 * GitHub starts this repository's scheduled runs hours late, and the frequent
 * ones only a few times a day whatever their cron says (docs/WORKFLOWS.md), so
 * these are the longest gaps we'd accept, not each cron's own interval.
 */
const FREQUENT = 1.5 * DAY;
const DAILY = 2 * DAY;
const WEEKLY = 9 * DAY;
const MONTHLY = 34 * DAY;

/** @typedef {{ file: string, maxHours: number, what: string }} Job */
/** @typedef {{ created_at: string, conclusion: string | null, display_title?: string }} Run */
/** @typedef {{ file: string, what: string, problem: string }} Problem */
/** @typedef {(method: string, path: string, body?: Record<string, unknown>) => Promise<any>} Api */

/** @type {Job[]} */
export const JOBS = [
  { file: "scheduled-scans.yml", maxHours: DAILY, what: "Customers' scheduled scans" },
  { file: "emerging-threats.yml", maxHours: FREQUENT, what: "Threat Watch and exploited-vulnerability alerts" },
  { file: "scan-windows.yml", maxHours: FREQUENT, what: "Scans of sites that have a scan window" },
  { file: "webhook-deliveries.yml", maxHours: FREQUENT, what: "Webhook deliveries" },
  { file: "scheduled-reports.yml", maxHours: FREQUENT, what: "Customers' scheduled reports" },
  { file: "weekly-fix-email.yml", maxHours: WEEKLY, what: "The weekly fix email" },
  { file: "lookout-reports-due.yml", maxHours: WEEKLY, what: "Reminders to us about Lookout reports to write" },
  { file: "weekly-funnel.yml", maxHours: WEEKLY, what: "The weekly totals email to us" },
  { file: "due-reminders.yml", maxHours: DAILY, what: "Customers' certificate and overdue-finding reminders" },
  { file: "threat-drafts-due.yml", maxHours: DAILY, what: "Reminders to us about Threat Watch drafts to review" },
  { file: "monthly-digest.yml", maxHours: MONTHLY, what: "The monthly score email" },
  { file: "uptime.yml", maxHours: FREQUENT, what: "The check that the site is up" },
  { file: "uptime-sync.yml", maxHours: FREQUENT, what: "Customers' uptime alerts" },
  { file: "easm-discovery.yml", maxHours: FREQUENT, what: "New subdomain discovery" },
  { file: "reverify-domains.yml", maxHours: DAILY, what: "Renewing proof that customers own their domains" },
  { file: "device-inventory-match.yml", maxHours: FREQUENT, what: "Matching devices to known vulnerabilities" },
  { file: "cve-index-sync.yml", maxHours: DAILY, what: "The local vulnerability index" },
  { file: "phishing-jobs.yml", maxHours: FREQUENT, what: "Phishing awareness jobs" },
  { file: "data-retention-cleanup.yml", maxHours: DAILY, what: "Deleting old data, as the privacy page promises" },
  { file: "deletion-requests.yml", maxHours: DAILY, what: "Reminders about account deletion requests" },
  { file: "db-size-guard.yml", maxHours: DAILY, what: "The database size and Threat Watch checks" },
  { file: "daily-blog.yml", maxHours: DAILY, what: "The daily brief" },
  { file: "publish-scheduled-posts.yml", maxHours: FREQUENT, what: "Publishing scheduled posts" },
  { file: "weekly-newsletter.yml", maxHours: WEEKLY, what: "The weekly newsletter" },
  { file: "dependency-audit.yml", maxHours: WEEKLY, what: "Checking our own packages for vulnerabilities" },
  { file: "npm-audit-fix.yml", maxHours: WEEKLY, what: "Fixing vulnerable packages" },
  { file: "scanner-tool-updates.yml", maxHours: WEEKLY, what: "Updates to the scan tools" },
  { file: "tool-integration.yml", maxHours: WEEKLY, what: "Testing the scan tools for real" },
  { file: "benchmark.yml", maxHours: WEEKLY, what: "The scanner accuracy benchmark" },
  { file: "test-clock.yml", maxHours: WEEKLY, what: "Finding tests that will expire and stop a release" },
];

/** Scheduled, but not checked here, and why. @type {Record<string, string>} */
export const UNWATCHED = {
  "schedule-watchdog.yml": "It runs this check, so it can't report that it stopped.",
};

/** The title of a scheduled-scans.yml run that adds no daily scans (its `run-name`). */
export const QUEUE_ONLY_TITLE = "Queue only";

const LABEL = "scheduled-jobs";
const TITLE = "Scheduled jobs that have stopped succeeding";
const FAILED = new Set(["failure", "timed_out", "startup_failure", "cancelled"]);

/** @param {number} hours */
const inDays = (hours) => `${Math.round((hours / DAY) * 10) / 10} days`;

/**
 * What's wrong with one job in plain words, or null. Pure.
 * @param {Job} job
 * @param {{ state: string, created_at: string } | undefined} workflow
 * @param {Run[]} runs newest first
 * @param {Date} now
 * @returns {string | null}
 */
export function judge(job, workflow, runs, now) {
  if (!workflow) return "The workflow was not found on GitHub.";
  if (workflow.state !== "active") return `The workflow is switched off (${workflow.state}).`;
  const finished = runs.filter((r) => r.conclusion !== null);
  // A job whose own setting is off (phishing awareness) runs and skips itself.
  if (finished[0]?.conclusion === "skipped") return null;
  const lastGood = finished.findIndex((r) => r.conclusion === "success");
  const since = lastGood === -1 ? workflow.created_at : finished[lastGood].created_at;
  const hours = (now.getTime() - Date.parse(since)) / 3_600_000;
  if (hours <= job.maxHours) return null;
  const failed = (lastGood === -1 ? finished : finished.slice(0, lastGood)).filter((r) => FAILED.has(r.conclusion ?? "")).length;
  const runsText = `${failed} run${failed === 1 ? "" : "s"}`;
  if (lastGood === -1) return `It has never succeeded in the runs GitHub lists${failed ? ` (${runsText} failed)` : ""}.`;
  if (failed) return `It has failed on ${runsText} since it last succeeded ${inDays(hours)} ago.`;
  return `It hasn't run successfully for ${inDays(hours)}.`;
}

/**
 * Every job with a problem. Throws if GitHub can't be read: that isn't "all fine".
 * @param {Api} api
 * @param {Job[]} [jobs]
 * @param {Date} [now]
 * @returns {Promise<Problem[]>}
 */
export async function checkJobs(api, jobs = JOBS, now = new Date()) {
  const { workflows } = await api("GET", "/actions/workflows?per_page=100");
  const byFile = new Map(workflows.map((/** @type {{ path: string }} */ w) => [w.path.split("/").pop(), w]));
  const checked = await Promise.all(
    jobs.map(async (job) => {
      const workflow = byFile.get(job.file);
      // Runs for a pull request or push say nothing about the schedule.
      const pages = workflow ? await Promise.all(["schedule", "workflow_dispatch"].map((event) => api("GET", `/actions/workflows/${job.file}/runs?event=${event}&per_page=100`))) : [];
      const runs = pages.flatMap((p) => p.workflow_runs).filter((r) => r.display_title !== QUEUE_ONLY_TITLE).sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
      return { job, problem: judge(job, workflow, runs, now) };
    }),
  );
  return checked.flatMap(({ job, problem }) => (problem ? [{ file: job.file, what: job.what, problem }] : []));
}

const CLOCK_QUIET_MINUTES = 60;

/**
 * Whether the job clock (src/lib/jobClock.ts) is still starting jobs. It starts
 * uptime.yml every 10 minutes, and GitHub's own schedule never counts as a
 * dispatched run. Only asked when JOB_CLOCK_ENABLED is "true".
 * @param {Api} api
 * @param {Date} [now]
 * @returns {Promise<Problem[]>}
 */
export async function checkClock(api, now = new Date()) {
  const { workflow_runs: [newest] } = await api("GET", "/actions/workflows/uptime.yml/runs?event=workflow_dispatch&per_page=1");
  if (newest && now.getTime() - Date.parse(newest.created_at) <= CLOCK_QUIET_MINUTES * 60_000) return [];
  return [{ file: "job-clock", what: "The clock that starts jobs on time", problem: "It has stopped, so jobs run only when GitHub gets to them, hours late. See docs/RUNBOOK.md 6.19." }];
}

/** @param {Problem[]} problems */
const marker = (problems) => `<!-- late: ${problems.map((p) => p.file).sort().join(" ")} -->`;

/** @param {Problem[]} problems */
export function issueBody(problems) {
  const rows = problems.map((p) => `| ${p.what} | \`${p.file}\` | ${p.problem} |`).join("\n");
  return `${marker(problems)}\nThese scheduled jobs haven't succeeded for longer than they should. Open each one under Actions to see why.\n\n| Job | Workflow | What's wrong |\n|---|---|---|\n${rows}\n\nThis issue is updated when the list changes, and closes itself once every job has succeeded again.`;
}

/**
 * One open issue while anything is late; silent while nothing changes.
 * @param {Api} api
 * @param {Problem[]} problems
 * @returns {Promise<"opened" | "updated" | "closed" | "unchanged">}
 */
export async function syncIssue(api, problems) {
  const [open] = await api("GET", `/issues?labels=${LABEL}&state=open&per_page=1`);
  if (problems.length === 0) {
    if (!open) return "unchanged";
    await api("POST", `/issues/${open.number}/comments`, { body: "Every scheduled job has succeeded again." });
    await api("PATCH", `/issues/${open.number}`, { state: "closed" });
    return "closed";
  }
  const body = issueBody(problems);
  if (!open) {
    await api("POST", "/issues", { title: TITLE, body, labels: [LABEL] });
    return "opened";
  }
  if (String(open.body ?? "").includes(marker(problems))) return "unchanged";
  await api("PATCH", `/issues/${open.number}`, { body });
  await api("POST", `/issues/${open.number}/comments`, { body: `The list changed. Late now:\n\n${problems.map((p) => `- ${p.what} (\`${p.file}\`): ${p.problem}`).join("\n")}` });
  return "updated";
}

/** @param {string} repo @param {string} token @returns {Api} */
function githubApi(repo, token) {
  return async (method, path, body) => {
    const res = await fetch(`https://api.github.com/repos/${repo}${path}`, {
      method,
      headers: { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "schedule-watchdog" },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(20_000),
    });
    if (!res.ok) throw new Error(`GitHub answered ${res.status} to ${method} ${path}`);
    return res.json();
  };
}

async function main() {
  const { GITHUB_REPOSITORY: repo, GITHUB_TOKEN: token } = process.env;
  if (!repo || !token) throw new Error("GITHUB_REPOSITORY and GITHUB_TOKEN are required");
  const api = githubApi(repo, token);
  const problems = [...(await checkJobs(api)), ...(process.env.JOB_CLOCK_ENABLED === "true" ? await checkClock(api) : [])];
  for (const p of problems) console.log(`LATE ${p.file}: ${p.problem}`);
  const late = problems.filter((p) => p.file !== "job-clock").length;
  console.log(`${JOBS.length - late} of ${JOBS.length} scheduled jobs are on time.`);
  if (process.argv.includes("--dry-run")) return;
  console.log(`Issue: ${await syncIssue(api, problems)}.`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error("check-scheduled-jobs failed:", err.message);
    process.exit(1);
  });
}
