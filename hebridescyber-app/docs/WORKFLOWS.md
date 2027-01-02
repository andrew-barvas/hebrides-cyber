# GitHub Actions workflows

Every workflow in the repo-root `.github/workflows/` (32 files, checked against
`master` on 2026-11-20). GitHub runs workflows only from there; there is no
workflow folder inside `hebridescyber-app/`. Times are UTC. GitHub's scheduler
often starts a cron run late, sometimes by hours, so a schedule here is the
earliest a run starts, not a guarantee.

Secrets are repository secrets (Settings → Secrets and variables → Actions →
Secrets); variables are repository variables (same page, Variables tab).
GitHub rejects secret names that start with `GITHUB_`, which is why the GitHub
App and token are stored as `GH_APP_ID`, `GH_APP_PRIVATE_KEY` and `GH_PAT`.

**Runner image.** Every job runs on `ubuntu-latest` except the `work` job in
`scheduled-scans.yml` and the job in `tool-integration.yml`, which are pinned
to `ubuntu-24.04` (#277). GitHub moved `ubuntu-latest` to 26.04, which ships
Python 3.14; prowler 5.47 refuses it and `docker/scan-tools.sh` installs
prowler as a hard requirement, so scheduled scans failed at tool install until
the pin. Keep the pin until prowler supports Python 3.14.

**When a scheduled job fails**, GitHub emails the person who last edited the
workflow's cron line, and the run shows red under Actions. Some jobs also open
or comment on a GitHub issue; that is noted per row.

**When a scheduled job stops succeeding**, for any reason including never
starting, `schedule-watchdog.yml` keeps one issue labelled `scheduled-jobs` that
names it, and closes the issue once every job has succeeded again. The list and
each job's allowance are in `src/scripts/check-scheduled-jobs.mjs`: 36 hours for
jobs that run several times a day, 48 hours for daily ones, 9 days for weekly
and 34 days for monthly, because GitHub starts scheduled runs late. Adding a
workflow with a cron means adding it there, and its name to the watchdog's
`workflow_run` list; tests fail until you do. To see
the answer without touching the issue, run
`node src/scripts/check-scheduled-jobs.mjs --dry-run` with `GITHUB_TOKEN` and
`GITHUB_REPOSITORY` set. If GitHub stops scheduled runs altogether the watchdog
stops with them, except that pushes and other workflows finishing also wake it.

## The job clock

GitHub starts scheduled runs a few times a day whatever their cron says, but
starts a dispatched run at once. In the week to 25 December 2026, 53 of 3,423
turns (1.5%) started within five minutes. The job clock fixes that for the jobs
that matter by the minute. It is **off until the owner turns it on**
(`docs/RUNBOOK.md` 6.19).

1. Every two minutes the database's scheduler (pg_cron) runs
   `job_clock_tick()` (migration 132), which sends a signed call to
   `POST /api/clock/tick` through pg_net.
2. The site works out which jobs are due (`src/lib/jobClock.ts`), claims each
   turn in `job_clock` so it is started once, and dispatches the workflow with
   `GITHUB_PAT`.
3. A start that failed is tried again at the next tick. After missed ticks each
   job starts once, not once per missed turn.

It starts `uptime`, `webhook-deliveries`, `uptime-sync`, `phishing-jobs` (when
switched on), `publish-scheduled-posts`, `scheduled-reports`,
`device-inventory-match`, `scan-windows`, `easm-discovery`, `emerging-threats`
and `scheduled-scans`, each at the times in its own cron line; a test compares
the two. The other scheduled workflows are left to GitHub, because a few hours
don't matter to them.

**Until the clock is on,** `schedule-watchdog.yml` starts the jobs customers wait
on when they are overdue. It wakes only when GitHub starts another scheduled
job, so it narrows the gaps but can't promise a time. It woke for six of those
jobs until 27 December 2026 and wakes for all of them since. Replayed over the
runs since 5 December, that cuts the waits of more than 2 hours from 78 to 51 and
the longest from 10.4 hours to 8.0.

**GitHub's schedule stays on as the fallback**, so a job can also run when it
wasn't due. Every job in the list must be safe to run twice: it runs one copy at
a time (`concurrency`, tested) and records what it has done.

**Cost:** none. pg_cron and pg_net are Supabase extensions, and Actions minutes
are free for a public repository. The alternative, a timer job on Azure
Container Apps, bills for its run time beyond a monthly free grant and needs
infrastructure that has never been applied (`azure/terraform/scan-workers.tf`).

**Is it working?** With the variable `JOB_CLOCK_ENABLED` set to `true`,
`schedule-watchdog.yml` adds the clock to its issue when it has started nothing
for an hour. To measure punctuality (the aim is 95% of turns started within five
minutes, over a week), run `npx tsx src/scripts/measure-job-clock.ts` with
`GITHUB_TOKEN` set. It only reads.

## Deploy and quality gates

| Workflow | Trigger | What it does | Secrets / variables | A failure means |
|---|---|---|---|---|
| `deploy.yml` (Deploy) | push and PR to `master`; manual (optional `baseline_up_to` to record old migrations as applied) | Runs lint, `tsc`, unit tests with coverage, Playwright e2e against the package that gets deployed, and a check of that package's size. These run side by side (unit tests in three parts, whose combined coverage is held to the floor), and the required check "Lint, typecheck, test" passes only if all of them did; on `master`, also runs the database tests (`db-tests.yml`) and, once all of those pass, waits for approval if the `prod` environment has a required reviewer, then applies migrations (`apply-migrations.ts`, ledger and checksum drift check), checks the schema, deploys to Azure Static Web Apps and curls `/api/health` | `AZURE_STATIC_WEB_APPS_API_TOKEN`, `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY`, `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `DATABASE_URL`, `SITE_URL`, `NEXT_PUBLIC_SENTRY_DSN`, `NEXT_PUBLIC_GA_MEASUREMENT_ID`, `NEXT_PUBLIC_STATUS_PAGE_URL`; variable `NEXT_PUBLIC_GOOGLE_SIGNIN` (shows "Continue with Google" when `true`, #273) | On a PR: a gate failed, don't merge. On `master`: the site was not deployed, or a migration failed to apply, or the deployed site's health check failed. Check which job is red |
| `db-tests.yml` (Database tests) | PR touching `sql/**`, `tests/db/**`, API routes or the other modules it lists; every release, run by `deploy.yml`; manual | Applies every migration to a throwaway Postgres and tests RLS per role, `claim_scan_job()` concurrency and migration idempotency | none | A migration doesn't apply or re-apply cleanly, or a table's RLS doesn't match `rls.db.test.ts`. If "Start Postgres" is the step that failed, no test ran: three registries are tried three times each, so run it again later. On `master` a failure stops the release |
| `dependency-audit.yml` | PR and push touching `package.json`/`package-lock.json`; Mondays 06:23; manual | `npm audit` of the app's own dependencies | none | A high or critical advisory in a production dependency. Dev-only advisories are listed in the summary but don't fail it |
| `npm-audit-fix.yml` | Mondays 06:47; manual | Runs `npm audit fix` (no `--force`) and opens or refreshes one rolling PR, branch `deps/npm-audit-fix` | `GH_PAT` (optional; without it the PR's checks need a close-and-reopen) | The fix or PR step failed; advisories may still be open |
| `sast-rules.yml` | PR and push touching `sast-rules/**`, `sast*.ts` or this workflow (so every Opengrep update); manual | Validates the rule files, runs the annotated tests beside each in-house code-scanning rule with the pinned Opengrep, then runs our own code scan with it | none | A rule is broken, its tests don't match, or Opengrep's flags or output changed; merging it would make every code scan report `error` |
| `terraform-security-scan.yml` | push and PR touching `azure/terraform/**`; manual | Checkov static analysis of the Terraform, `soft_fail: false` | none | A new, untriaged infrastructure finding: fix it or add a documented skip in `main.tf` |
| `benchmark.yml` (Scanner accuracy benchmark) | Mondays 04:17; PR and push touching `src/lib/scanners/**` or `bench/**`; manual | Scores the base checks against local fixture sites; optional network job on manual dispatch | none | Precision or recall dropped below `bench/baseline.json`, or a must-find / must-not-find expectation broke. The network job never fails the run |
| `test-clock.yml` (Tests with the clock ahead) | Tuesdays 05:37; PR touching it or `vitest.setup.ts`; manual | Runs the unit tests as if it were 30 days from now (`TEST_DAYS_AHEAD`) | none | A test compares a fixed date with the real clock, so it will fail within 30 days and stop deploys. Pin the clock in that test file |
| `agent.yml` (Device Agent) — **new, P1-5** | PR and push to `master` touching `agent/**`; manual | `gofmt`, `go vet` and `go test` for the Go device agent on Linux, Windows and macOS (`-race` on Linux), then cross-compiles **unsigned** binaries for six targets with `SHA256SUMS` as a 14-day artifact | none | The agent doesn't build or a collector test broke. The artifact isn't for customers until signing exists (`agent/SIGNING.md`) |
| `agent-release.yml` (Device Agent Release) — **new** | push of a tag `agent-v*`; PR touching `agent/**`, the workflow or `agentRelease.json`; manual | On a tag: tests, builds, packages (`.deb`, `.rpm`), installs and removes the packages in containers, signs `SHA256SUMS` with keyless cosign, attests the build and publishes a GitHub release. A PR or manual run is a dry run that publishes nothing. Also checks the dashboard only offers a release that exists and verifies | none for Linux. Windows: variables `AGENT_AZURE_CLIENT_ID`, `AGENT_AZURE_TENANT_ID`, `AGENT_AZURE_SIGNING_ENDPOINT`, `AGENT_AZURE_SIGNING_ACCOUNT`, `AGENT_AZURE_SIGNING_PROFILE`. macOS: secrets `AGENT_MACOS_CERTS_P12`, `AGENT_MACOS_CERTS_PASSWORD`, `AGENT_MACOS_NOTARY_KEY`; variables `AGENT_MACOS_NOTARY_KEY_ID`, `AGENT_MACOS_NOTARY_ISSUER`. Either platform is skipped with a notice while any of its settings is missing | Nothing was published: the release goes public in the last step. Fix it or re-run the failed jobs (`agent/SIGNING.md`) |
| `tool-integration.yml` | Mondays 04:17; PR that moves a tool's version (`docker/scan-tools.sh`) or edits this workflow; push to `master` touching those or the tool wrappers, `crawler.ts`, `cveIndex.ts`, `execTool.ts` and similar; manual (use this to check a wrapper-only PR) | Runs the real scan tools against a deliberately vulnerable app on localhost so the parsers are checked against real output. **Pinned to `ubuntu-24.04`** | none | A tool's output or install changed and a parser or install check no longer matches. On a tool-update PR this is the gate |
| `scan-worker-image.yml` | PR and push touching `Dockerfile`, `docker/**`; manual | Builds the `scan-worker` image without pushing; every pinned tool must download, match its SHA-256 and run; then checks the entrypoint reaches the worker | none | A tool pin is wrong or a tool no longer installs. Fix it before it reaches a scheduled scan |
| `scanner-tool-updates.yml` | Tuesdays 05:41; manual (optional single tool) | Checks every pinned scan tool against upstream and opens one PR per tool with a newer stable release at least 14 days old, hash cross-checked. Moves the pins in the workflows and in `docker/scan-tools.sh`, which the scan workers install from. Does the same for detection data pinned to a commit (`DETECTION_DATA`: the retire.js library data and the benchmark's copy of it). Since #259 a failed update job runs `report-errors`, which opens or comments on one "Scanner tool auto-update needs attention" issue | `GH_PAT` (Contents, Pull requests and Workflows write) | Usually the `GH_PAT` push failed (OT-49). An issue is opened with the run link |

## Scans

| Workflow | Trigger | What it does | Secrets / variables | A failure means |
|---|---|---|---|---|
| `scheduled-scans.yml` (Scheduled Scans) | daily 03:00; manual | `enqueue` adds a `scan_jobs` row for each verified monitored target that is due (Basic weekly, Pro/Agency daily); `work` installs the scan tools and a ZAP daemon and a matrix of shards drains the queue with `executeScan`; `verify` fails the run when scans ran the extended tier but no tool completed (`scanRunVerification.ts`). **`work` is pinned to `ubuntu-24.04`** | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `CREDENTIALS_ENC_KEY`, `RESEND_API_KEY`, `SENTRY_DSN`, `GH_APP_ID`, `GH_APP_PRIVATE_KEY`, `GH_PAT`, `AZURE_STORAGE_CONNECTION_STRING`, `AZURE_OPENAI_*`, `GOOGLE_SAFE_BROWSING_API_KEY`, `HIBP_API_KEY`, `NVD_API_KEY`, `WPSCAN_API_TOKEN`, `INTERACTSH_TOKEN`, `PROWLER_AWS_ACCESS_KEY_ID`, `PROWLER_AWS_SECRET_ACCESS_KEY`, `STRIX_LLM_API_KEY`; variables `NEXT_PUBLIC_SITE_URL`, `AI_TRIAGE`, `DISABLE_OAST`, `INTERACTSH_SERVER`. Optional keys only switch features on | Scheduled scans did not run or did not finish; jobs stay queued for the next run. Failed 2026-11-17 to 19 (tool install under Python 3.14) until #277 |
| `scan-windows.yml` (Scan windows) | hourly at :41; the watchdog when 60 minutes overdue; manual | Pauses sites over their plan's limit and resumes them when there is room (`siteLimits.ts`), then queues scans for sites that have a scan window, when it's open and they're due, then starts `scheduled-scans.yml` with `skip_enqueue`. The nightly run alone would never scan a site whose window is shut at that time | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY` | Sites with a daytime window go unscanned |
| `on-demand-scan.yml` (On-Demand Scan) | dispatched by the app (`onDemandScanTrigger.ts`) after a verified "Run scan" or `POST /api/v1/scans`; manual | Claims queued on-demand jobs and runs them passive-only (no tool installs) | Same core secrets as above minus the GitHub App, Azure Blob and Prowler ones; variables `NEXT_PUBLIC_SITE_URL`, `AI_TRIAGE`, `DISABLE_OAST`, `INTERACTSH_SERVER` | That customer's scan waits for the next scheduled run. If dispatch itself fails, the app falls back to the same |
| `easm-discovery.yml` (EASM Discovery) | every 6 hours at :25; manual (`dry_run`) | Finds newly certificated subdomains of every verified target of an active subscriber via certificate logs and HEAD probes, records them and alerts the owner. Then looks up the hosts each customer accepted and alerts the owner to any gone from DNS for a day | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `RESEND_API_KEY`; variable `NEXT_PUBLIC_SITE_URL` | A due alert could not be delivered (it retries next sweep), or the sweep crashed. A certificate-log outage decides nothing and does not fail it |
| `cve-index-sync.yml` (CVE Index Sync) | nightly 02:50; manual (`max_pages`, default 200; `rebuild`) | Pages NVD's CVE feed into the local CPE → CVE index used by service, device and Kit Watch matching. `rebuild` reads every CVE again over the finished index, for when what we keep of each one changes (steps in `ARCHITECTURE-NOTES.md`, "CVE index storage"). Since #268 the index is gzipped objects in the private Supabase Storage bucket `cve-index`, or Azure Blob when `CVE_INDEX_STORE=azure`. Resumable | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `NVD_API_KEY` (optional, 10x rate limit), `AZURE_STORAGE_CONNECTION_STRING` (only for the Azure backend); variable `CVE_INDEX_STORE` | The index wasn't refreshed. After 7 days without a successful run every service CVE lookup reports `error`, never "no CVEs". A failed rebuild leaves the old index in use |
| `device-inventory-match.yml` (Device Inventory Match) — **new, P1-5** | hourly at :17; manual (`dry_run`) | For each active device whose latest agent report is newer than its last match: OSV.dev for Debian/Ubuntu/Alma/Rocky packages, the CPE index for a curated list of desktop programs, endoflife.date for the OS, then re-checks the Cyber Essentials 14-day rule (`src/lib/deviceAgent/matchJob.ts`). Before migration 086 it exits with nothing to do | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `AZURE_STORAGE_CONNECTION_STRING` (Azure CVE index only); variable `CVE_INDEX_STORE` | At least one device couldn't be matched (each error is listed). A failed OSV, index or endoflife.date lookup isn't a run failure: that device's match is stored as `partial` and shows as "not enough evidence" |
| `cve-index-export.yml` (CVE index export) | manual only | **One-off, already run** on 2026-11-20: copied 409,088 CVEs and 2,273,094 criteria from the old Postgres tables into object storage with the sync state. The tables are gone (migration 081), so it has no source now and is kept for reference | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `DATABASE_URL`, `AZURE_STORAGE_CONNECTION_STRING`; variable `CVE_INDEX_STORE` | Expected if run now: there is nothing to export. Don't re-run |

## Customer email and alerts

| Workflow | Trigger | What it does | Secrets / variables | A failure means |
|---|---|---|---|---|
| `weekly-fix-email.yml` (Weekly Fix Email) — **new, #255** | Mondays 08:00; manual | Emails each active subscriber the single most urgent open finding across their sites (top of the "fix this first" rank), how to fix it and a link to check it's fixed. Skips anyone who turned it off (`subscriptions.notify_weekly_fix`), anyone with nothing worth fixing, and anyone sent one in the last 6 days, so a re-run never double-sends. Adds Threat Watch's still-open threats and failing checks when that's on | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `RESEND_API_KEY`; variables `NEXT_PUBLIC_SITE_URL`, `THREAT_WATCH_ENABLED` | At least one send failed, or an account's Threat Watch items couldn't be read. Failed sends aren't recorded, so the next run (or a manual re-run) retries them |
| `lookout-reports-due.yml` (Lookout reports due) | Mondays 07:23; manual | Emails us the Lookout reports that are late or due within ten days: every month on Assured, every quarter on Essentials. Sends nothing when none are. Its log shows counts only | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `RESEND_API_KEY`, `CONTACT_EMAIL` (optional) | A read failed, or a reminder was due and couldn't be sent |
| `weekly-funnel.yml` (Weekly totals) | Mondays 07:11; manual | Emails us last week's free checks, sign-ups, accounts that proved a first site and accounts that started paying, beside the week before (`weeklyFunnel.ts`), and counts how many people used a phone (`phoneUse.ts`). If that count fails the email says so and the run fails. Always sent. Its log never shows the figures | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `RESEND_API_KEY`, `CONTACT_EMAIL` (optional) | The totals couldn't be counted or sent |
| `due-reminders.yml` (Due reminders) | daily 07:52; manual | Emails customers about devices with the agent that have sent nothing for 14 days (`deviceAgent/quietDevices.ts`), certificates with 30, 14, 7 or 1 days left (`certificateReminders.ts`) and findings that fell due or overdue (`slaDaily.ts`), and fixed penetration-test findings a scan has seen again (`testFindingReturns.ts`), and dates coming up in a penetration test (`engagementReminders.ts`) or agreed after one (`fixDateReminders.ts`), and Cyber Essentials certificates about to end (`ceRenewalReminders.ts`), then keeps the day's Pulse counts (`pulseHistory.ts`). Its log shows counts only | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `RESEND_API_KEY` | A read failed, or a reminder couldn't be sent |
| `threat-drafts-due.yml` (Threat drafts due) | daily 07:37; manual | Emails us the Threat Watch drafts due for review (`threatWatch/draftQueue.ts`). Sends nothing when none are. Its log shows counts only | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `RESEND_API_KEY`, `CONTACT_EMAIL` (optional) | A read failed, or a reminder was due and couldn't be sent |
| `emerging-threats.yml` (Emerging Threat Alerts) | every 6 hours at :40; manual (`dry_run`) | Matches CVEs newly added to CISA KEV against each paying customer's latest scan per site and alerts by email (and Slack/Teams on Pro and up). Its last step copies CISA's list into the automatic list on `/threats` | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `RESEND_API_KEY`, `NVD_API_KEY` (optional); variable `NEXT_PUBLIC_SITE_URL` | A KEV, NVD or OSV lookup or a send failed. Never treated as "not affected". NVD timeouts without a key are the usual cause (OT-17) |
| `scheduled-reports.yml` (Scheduled Reports) | hourly at :15; manual | Sends due daily, weekly and monthly reports to their recipients | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `RESEND_API_KEY`; variable `NEXT_PUBLIC_SITE_URL` | A due report wasn't sent |
| `monthly-digest.yml` (Monthly Digest) | 1st of the month 07:30; manual | Sends each active subscriber one Security Score digest covering their monitored sites | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `RESEND_API_KEY`; variable `NEXT_PUBLIC_SITE_URL` | The digest didn't go out |
| `uptime-sync.yml` (Uptime sync) | every 15 minutes; manual | Refreshes each customer's own UptimeRobot monitors and sends one down and one recovered message per outage | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `CREDENTIALS_ENC_KEY`, `RESEND_API_KEY`; variable `NEXT_PUBLIC_SITE_URL` | Statuses weren't refreshed this round; a failed provider call never changes a stored status |
| `repo-link-reminders.yml` (Repo Link Reminders) — **new, #267** | manual only; `dry_run` defaults to **true** | Emails owners whose connected repositories aren't linked to a site, once per connection (`repo_connections.link_reminder_sent_at`). Since #248 an unlinked repository is never scanned. Run once with dry run to see the list, then again unticked | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `RESEND_API_KEY`; variable `NEXT_PUBLIC_SITE_URL` | A send failed; it isn't recorded, so the next run retries |

## Content

| Workflow | Trigger | What it does | Secrets / variables | A failure means |
|---|---|---|---|---|
| `daily-blog.yml` (Daily Cyber Security Brief) | four tries a day (06:17, 10:17, 14:17, 18:17 UTC); manual with optional `date` (catch-up) and `force` | Publishes the daily post from KEV, NVD and security news; AI write-up if Azure OpenAI is set (saved as a draft for a person to approve), otherwise a templated post. The first try that finds no brief for the day publishes; later tries do nothing. A `date` up to 60 days back writes a catch-up brief from that day's data | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `AZURE_OPENAI_KEY`, `AZURE_OPENAI_ENDPOINT`, `AZURE_OPENAI_DEPLOYMENT` (optional) | No post today |
| `blog-cleanup.yml` (Blog Cleanup) — **new, #337** | manual only; `dry_run` defaults to **true** | Cleans published posts with `src/lib/blogSafety.ts`: removes "most common issues" lines naming a customer's site or scanner noise, takes tool names off the rest, removes the old developer note. Logs counts per post, never the removed text | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY` | A post failed to save; rerun, already-clean posts are skipped |
| `weekly-newsletter.yml` (Weekly Newsletter) | Mondays 07:00; manual | Publishes the weekly roundup post | Same as the daily blog | No newsletter this week |
| `publish-scheduled-posts.yml` | hourly at :12; manual | Flips blog posts with status `scheduled` to `published` once their date passes | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY` | A scheduled post is late |

## Data protection and housekeeping

| Workflow | Trigger | What it does | Secrets / variables | A failure means |
|---|---|---|---|---|
| `db-size-guard.yml` (DB size guard) — **new, #268** | daily 06:15; manual | Writes the database size and largest tables to the job summary against the Supabase Free plan's 500 MB. Emails a warning from 70% (350 MB) | `DATABASE_URL`, `RESEND_API_KEY`; variable `ALERT_EMAIL` (optional, default admin@hebridescyber.co.uk) | **The database is at or above 85% (425 MB)**, or the size couldn't be read. Over 100% Supabase can make the project read-only. Look at the largest tables in the summary. Expected size after #268: about 17 MB |
| `data-retention-cleanup.yml` | daily 04:00; manual | Deletes scan results older than 12 months, report PDFs older than 90 days and contact enquiries older than 12 months, as `/privacy` promises, and audit log entries older than 12 months. Then keeps the asset register in step, including what connected cloud accounts have open to the internet (`docs/ASSET-REGISTER.md` §7) | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `AZURE_STORAGE_CONNECTION_STRING` (PDF cleanup skipped without it, OT-29), `CREDENTIALS_ENC_KEY` (opens cloud account details), optional `PROWLER_AWS_ACCESS_KEY_ID`/`PROWLER_AWS_SECRET_ACCESS_KEY` (accounts connected by role) | Retention wasn't enforced today |
| `deletion-requests.yml` (Account deletion reminders) | daily 06:47; manual | Emails the operator about erasure requests due within 7 days or overdue. Erasure itself stays a manual command | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `RESEND_API_KEY`, `CONTACT_EMAIL` (optional) | A due reminder couldn't be sent: check the erasure queue by hand |
| `schedule-watchdog.yml` (Schedule watchdog) | after any other scheduled workflow finishes; every 2 hours at :23; manual | Starts these when their newest run began too long ago: `uptime-sync` and `webhook-deliveries` (30 minutes), `scan-windows` and `scheduled-reports` (1 hour), `emerging-threats` (3 hours) and `scheduled-scans` (26 hours; runs titled "Queue only" don't count). It also checks that every scheduled workflow has succeeded recently, and that the job clock is alive, keeping one issue labelled `scheduled-jobs` | variables `JOB_CLOCK_ENABLED` (`true` once the clock is on), `THREAT_WATCH_ENABLED` | `late` failed: GitHub's run history couldn't be read, so nothing is known about the jobs. A late job is an open issue, not a failed run |
| `uptime.yml` (Uptime) | every 10 minutes; manual | Probes the live site's `/api/health` and checks the bare domain redirects to www; opens a GitHub issue labelled `uptime` when down or degraded and closes it on recovery | `SITE_URL` | The site is down or degraded (Supabase, Stripe or the queue check failed). Treat as an incident. Actions cron can run late, so this is a backstop, not the primary pager |

## Manual operations

| Workflow | Trigger | What it does | Secrets / variables | A failure means |
|---|---|---|---|---|
| `set-plan.yml` (Set account plan) | manual: email, plan, reason, `confirm` (dry run unless ticked) | Grants a plan outside Stripe, tagged `source='admin'` and audited | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY` | The grant wasn't written; nothing changed |
| `encrypt-stored-secrets.yml` | manual: `confirm` (dry run unless ticked), `change_key`, `new_key_code` | Rewrites any customer secrets still stored in plaintext as encrypted; skips those already encrypted. With `change_key`, moves them all from the old key to the new one (`RUNBOOK.md` 7.4) | `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`, `CREDENTIALS_ENC_KEY` | Some rows couldn't be encrypted; the summary lists them |
| `deploy-containerapp.yml` (Deploy (Container Apps)) | manual only | Alternative deploy of the site as a container (image on ghcr.io) to Azure Container Apps. Not the live path; its Azure resources were deleted on 2026-12-12 and must be re-created first | `AZURE_CREDENTIALS`, `AZURE_RESOURCE_GROUP`, `AZURE_CONTAINER_APP_NAME`, `NEXT_PUBLIC_SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY`, `NEXT_PUBLIC_SITE_URL` | The alternative deploy failed; the live site is unaffected |
| `deploy-scan-worker.yml` (Deploy (scan worker)) | manual only | Builds the `scan-worker` image, pushes it to ghcr.io (must be a public package) and points the Azure Container Apps Job at it. Needs the owner's Terraform apply first; until then scans run in GitHub Actions | `AZURE_CREDENTIALS`, `AZURE_RESOURCE_GROUP` | The always-on worker wasn't updated; GitHub Actions scanning is unaffected |

## Added or changed since 2026-11-18

| Change | PR |
|---|---|
| `weekly-fix-email.yml` added | #255 |
| `repo-link-reminders.yml` added | #267 |
| `daily-blog.yml` tries four times a day, publishes once, and can catch up a missed day | #334 |
| `blog-cleanup.yml` added | #337 |
| `deploy.yml` sends Azure the standalone package and checks its size on every PR | #352 |
| `db-size-guard.yml` and `cve-index-export.yml` added; `cve-index-sync.yml` gains `CVE_INDEX_STORE`, `AZURE_STORAGE_CONNECTION_STRING` and a larger Node heap for a full rebuild; `tool-integration.yml` builds the prowler environment with the system Python | #268 |
| `scanner-tool-updates.yml` opens an issue when an update push fails | #259 |
| `scheduled-scans.yml` `work` job and `tool-integration.yml` pinned to `ubuntu-24.04` | #277 |
| `deploy.yml` builds `NEXT_PUBLIC_GOOGLE_SIGNIN` into the site | #273 |
| `agent.yml` and `device-inventory-match.yml` added (device patch-audit agent) | P1-5 |
| `agent-release.yml` added (signed agent releases) | device agent release pipeline |
| Dependabot bumps to pinned actions (Checkov action, Docker login action) | #244, #215 |
