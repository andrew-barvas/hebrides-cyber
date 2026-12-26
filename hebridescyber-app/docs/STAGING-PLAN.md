# Staging site and approval before production: plan

Status: written 17 December 2026. The approval step alone was built on 26
December 2026, ahead of staging: the `approve` job in `deploy.yml` uses the
`prod` environment, so adding a required reviewer there makes every release wait.
The staging site isn't built. When it is, it goes before that job.

## Why

Today every merge to `master` goes straight to the live site. The Deploy run in
`.github/workflows/deploy.yml` applies database migrations to the live database
and uploads the build to the live Static Web App, with no person in the loop.
Branch protection asks for a pull request and the "Lint, typecheck, test" check,
but no approving review. The GitHub environment `prod` exists, but it has no
protection rules and no job uses it.

Tests run against a mocked Supabase (unit and browser tests) and a throwaway
Postgres (db tests). Nothing runs against a real deployed copy before customers
get it. A Next.js upgrade, a broken app setting or a migration that only fails on
real data reaches customers first.

## What it will look like

1. A PR merges to `master`.
2. The Deploy run builds once, applies migrations to the **staging** database and
   deploys to the **staging** site. It then checks the staging site (health, the
   login page, a signed-out Threat Watch route).
3. The production job then waits. GitHub shows **Review deployments** on the run,
   and emails you. Nothing reaches customers until you click **Approve and deploy**.
4. On approval, the job applies migrations to the live database, deploys to the
   live site and runs the existing health check.

If you never approve, production stays as it was. A newer merge replaces the one
waiting, since it contains everything the older one had.

## Parts and cost

All of it fits the free plans already in use. Checked against the providers'
docs on 17 December 2026; recheck before building.

| Part | Plan | Cost | Limits to know |
|---|---|---|---|
| Staging site: a **second** Azure Static Web App | Free | £0 | Same Free limits as live. No password protection on Free, so the site is public; it holds test data only and sends `noindex`. |
| Staging database: a second Supabase project | Free | £0 | Two active free projects per account. Pauses after about a week without activity; restore from the dashboard, data kept. 500 MB. |
| Approval: required reviewer on `prod` | GitHub Free, public repo | £0 | Required reviewers are free on public repositories only. If the repo is ever made private, the rule is ignored and deploys go straight through again. |
| Payments | Stripe test mode | £0 | Test keys and a test webhook pointed at the staging site. |
| Email | none on staging | £0 | Without `RESEND_API_KEY`, `src/lib/email.ts` sends nothing. Supabase's own auth emails go only to the test addresses used on staging. |

### Why a second Static Web App, not a preview environment

The Free plan has three preview environments on the existing app. I couldn't
confirm from Microsoft's docs that a preview environment can have its own
server-side settings. If it shares production's, a "staging" deploy would read
and write the live database. A second app has its own settings and its own
deploy token, so a staging deploy can't touch production even by mistake.

## Rules that keep staging away from production

- **Separate secret names.** Staging uses `STAGING_DATABASE_URL`,
  `STAGING_SUPABASE_URL`, `STAGING_SUPABASE_SERVICE_ROLE_KEY`,
  `STAGING_NEXT_PUBLIC_SUPABASE_URL`, `STAGING_NEXT_PUBLIC_SUPABASE_ANON_KEY` and
  `STAGING_AZURE_STATIC_WEB_APPS_API_TOKEN`, stored in a GitHub environment
  called `staging`. Not the same names as production: an environment secret
  that's missing falls back to the repository secret of the same name, which is
  production's. The staging job stops if any `STAGING_` secret is empty.
- **No production data on staging.** Staging gets migrations and test accounts
  only. Copying live data would put customers' scan results on a public test
  site.
- **Scheduled jobs stay production-only.** The 22 workflows that use the service
  role key (scans, Threat Watch runs, emails, retention, reports) keep running
  against production and nothing else. Staging gets no scanners or scheduled
  emails. A manual run against staging can be added later if needed.
- **No live keys on staging.** No Resend key, Stripe test keys only, Google
  sign-in off, Threat Watch flag on so its pages can be checked.

## Changes to build

In `.github/workflows/deploy.yml`:

1. Split `migration-check` and `deploy` into `staging` and `production` jobs.
   - `staging`: `environment: staging`, needs `check`. Applies migrations with
     `STAGING_DATABASE_URL`, verifies the schema against the staging project,
     builds with the staging public variables, uploads to the staging app, then
     checks `/api/health` (200), `/login` (200) and `/api/threats` signed out
     (401).
   - `production`: `environment: prod`, needs `staging`. The current migration,
     verify and deploy steps, unchanged, plus the existing health check.
2. Concurrency: keep `cancel-in-progress` for `check`, but never cancel a job that
   has started applying migrations. Give `production` its own group
   (`deploy-prod`) with `cancel-in-progress: false`. GitHub keeps only the newest
   run waiting for approval in a group.
3. `workflow_dispatch` keeps working, and goes through the same approval.

In the app:

4. When `NEXT_PUBLIC_SITE_ENV=staging`, `src/proxy.ts` sends
   `X-Robots-Tag: noindex, nofollow` on every page, and a thin banner says "Staging:
   test data only". Use `isStagingSite()` (`src/lib/siteEnv.ts`) for both. It
   already shows the demo-accounts hint on `/login` on staging (and locally) but
   never on the live site.

Docs: `WORKFLOWS.md` (Deploy), `RUNBOOK.md` (how to approve, how to roll back,
what to do when staging is paused), `CLAUDE.md` (sessions merge, check staging,
then ask the owner to approve production).

Tests: unit test for the banner and header. Run `actionlint` on the workflow. The
first real run is the test: merge a docs-only change and watch it wait for
approval.

## Owner-only steps

These need your accounts, so they're OT items, not code:

1. Create a second Supabase project on the Free plan, same region as production.
   Set its Auth site URL and redirect URLs to the staging site's address.
2. Create a second Azure Static Web App on the Free plan, linked to no repository
   ("Other" deployment source). Copy its deployment token.
3. In GitHub: create the `staging` environment and add the `STAGING_` secrets.
   On `prod`, add yourself as a required reviewer. Leave **Prevent self-review**
   off: merges are made from your account, so with it on you couldn't approve
   your own deploys. Restrict `prod` to the `master` branch.
4. In the staging Static Web App's settings, add its server-side settings
   (Supabase URL and service role key for the staging project, Stripe test keys,
   `NEXT_PUBLIC_SITE_ENV=staging`, `THREAT_WATCH_ENABLED=true`), and no Resend key.
5. In Stripe test mode, add a webhook to the staging site and put its signing
   secret in the staging app's settings.

## How working changes

- Sessions keep merging only with your approval, and only on green checks.
- After a merge, the session checks the staging site and tells you what it saw.
  You then click Approve in GitHub, or tell the session to hold.
- A deploy waits up to 30 days for approval, then GitHub cancels it.
- Rolling back is unchanged: revert on `master`. The revert goes through staging
  and then waits for your approval like any other change, so for an urgent fix
  approve straight away.

## What staging won't catch

- Scanner and scheduled-job behaviour, which stays production-only.
- Problems that only show with real data volumes or real customers' sites.
- Anything in Azure or Supabase settings that differs between the two
  environments. Keep the two apps' settings lists in step; the runbook will list
  them.
