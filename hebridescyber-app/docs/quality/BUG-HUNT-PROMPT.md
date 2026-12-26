# Hebrides Cyber: adversarial bug hunt

## Goal

Find, reproduce, fix and lock down real bugs that existing tests, reviews and earlier fixes missed. Passing tests, closed PRs and "fixed" notes are claims to check, not evidence. Don't invent defects: "I looked and found nothing" is a valid result for an area.

Work through every phase without stopping for approval, except where **Stop and ask** applies.

## Ground rules

1. Read `hebridescyber-app/CLAUDE.md` first. Its numbered rules override this prompt. For long docs, search the headings and read only the part you need.
2. **Never touch production.** No real Supabase, Stripe, Azure, Resend or GitHub App credentials. No scans of any host except localhost and the repo's own fixtures. E2E stays on the `example-project` reference.
3. **The repo is public.** Put anything that could help an attacker (auth, tenant isolation, SSRF, secrets, scope bypass) in the session scratchpad and tell the owner in chat. Don't write it in the repo, a branch name, a test name, an issue or a PR.
4. **Don't commit, push, deploy or open PRs** unless the owner says so in this session.
5. No new packages, paid services or architecture. The `scan_jobs` queue and its workers already exist: test them, don't replace or duplicate them.
6. Never lower a coverage threshold, loosen an assertion, skip a test or swallow an error to get a pass. If a test asserts the buggy behaviour, change it and say why.
7. Never edit an applied migration. A schema fix is a new, re-runnable migration with the next free number. Check open PRs for a clash.
8. Every file is CRLF. Use the Edit tool.

**Stop and ask** before: a fix that changes documented behaviour, pricing, plan limits or legal wording; a destructive migration; anything touching the offensive gate's decision; or a fix needing a new dependency.

## Phase 0: baseline

- Record branch, commit and `git status`. List open PRs and don't duplicate their work.
- Use the Node version in `deploy.yml`, then `npm ci`.
- Run lint, `npx tsc --noEmit`, unit tests with coverage, e2e and database tests. Record exit codes, not summary lines: Vitest can print "passed" and still fail with `Errors 1 error`.
- Run independent checks at the same time, and split the unit suite with `--shard`. Limit it to what the machine can carry: this suite is known to time out under load. Run only one Next build at a time.
- Database tests need Postgres 16. Start a throwaway container with a unique name on a free port, and set `DATABASE_URL` to it explicitly after checking it says localhost. Tests that need PostgREST skip without it: run them with the version `db-tests.yml` pins, or list them as not run.
- Rerun any failure on its own before calling it a bug. Sort failures into real bug, load-related or environment.

## Phase 1: bug archaeology

Read the fix history (`git log -i --grep=fix`), PR descriptions (especially "Known limits", "Known and left", "Not checked", "Not run"), `docs/NEXT-STEPS.md`, open issues and failed CI runs. If you have access, read `docs/audit-2026-12/` and `docs/AUDIT-2026-11-POST-MERGE.md` in the private docs repo.

For each past fix that matters, ask:

1. What was the root cause, in one sentence?
2. Is there a test that fails if the fix is reverted? Revert it locally, run the test, restore it.
3. **Where else does the same cause exist?** Fixes here have often covered the reported file and missed its siblings.
4. Did a later change undo or bypass it?

Mark each: confirmed resolved, regression, partly resolved, unresolved, unverified, or no longer applicable.

## Phase 2: hunt by bug family

These causes have produced real bugs in this repo. Search every area for each one before moving to general review.

| # | Family | What to look for |
|---|---|---|
| A | **A failed read treated as "nothing there"** | `const { data } = await ...` with no `error`; `?? []`; `.catch(() => null)`. Ask what the user is told, and what gets written, when the read fails |
| B | **"Couldn't check" treated as "clean"** | A timeout, block, 403, 429, bad JSON or missing tool that ends as `checked` with no findings, so a finding is marked fixed, a ticket closes or a score rises |
| C | **Row limits** | Supabase returns at most 1,000 rows. Unpaged lists, `.in()` with long lists, counts made from a page, paging without a stable order |
| D | **Ownership** | Routes use the service role, which bypasses RLS. Any ID from the path, query or body that isn't checked against the caller, including child IDs, storage paths and team roles |
| E | **Plan and entitlement** | Gating on `plan` without `status`; grace period, downgrade, lapse, admin and team-member cases; limits checked in the browser only |
| F | **Races and repeats** | Read-then-write limits; double clicks; two workers; cancel against finish or retry; Stripe events repeated or out of order; a job that dies between sending an email and recording it |
| G | **Writes that half succeed** | Several writes with no rollback, unchecked update errors, updates matching no rows, success shown before saving |
| H | **Finding identity** | Unstable or missing `checkId`, missing aliases, host differences (www, case, port, trailing slash), duplicates across tools |
| I | **Time** | UTC against UK time, clock changes, month ends, "within N days" boundaries, null dates, cron runs that are late or skipped |
| J | **Tools and processes** | Anything outside `execTool`; exit codes ignored; partial output parsed as complete; a tool that never installed |
| K | **Hostile or odd input** | Redirects, DNS answers and private addresses in outbound requests; huge bodies; Unicode and punycode hosts; HTML in emails and PDFs; spreadsheet formulas in CSV; slow regular expressions |
| L | **Tests that can't fail** | Mocks that return what the code wants, mocks that ignore filters such as `.eq("owner", ...)`, assertions on the mock itself, missing `await` |

For each family: list every candidate, rank by harm, then prove or dismiss from the top. Report how many you listed, checked, confirmed and dismissed. A search match is a lead, not a bug.

## Phase 3: product by product

Trace real workflows end to end, and at each step ask what happens on failure, retry, cancel, permission change and concurrent use.

| Area | Workflows to break |
|---|---|
| **Scanner** | Prove a domain, queue, claim, run, save, diff, lifecycle, score, alert, report. Failed or partial scan shown as complete; cancel and retry; domain proof expiring mid-queue |
| **Findings and work list** | Assign, snooze, accept, retest, reopen, ticket sync. The shared states in `docs/WORK-LIST.md` must hold everywhere |
| **Lookout** | Site limits, alerts, analyst report, sent reports staying unchanged, due reminders |
| **Exploit** | Passive by default, scope, window, expiry, kill switch unreadable means on, refusal audited, `hostAllowedInRun` for discovered hosts. Test with fakes only |
| **Threat Watch, kit watch** | Feed down, stale or malformed; version ranges and pre-releases; "couldn't check" never shown as "not affected"; alert repeats |
| **Pulse, assets** | Unknown never counted as zero; merges and duplicates; history gaps |
| **Device agent** (`agent/`, Go) | Token renewal and expiry, clock error, offline then late report, replay, bad inventory |
| **Phishing awareness** | Token links, mail scanners counted as clicks, authorisation expiry, training rules |
| **Accounts and billing** | Sign-up, two-step sign-in, invites, role changes, API keys and IP allowlists, checkout, portal changes, cancellation, export, erasure |
| **AI wording and triage** | Azure OpenAI missing, slow, cut off or returning invalid JSON; prompt injection from scanned content; AI text never shown as scan evidence |
| **Scheduled jobs** | Every workflow in `docs/WORKFLOWS.md`: missed, repeated and overlapping runs; a green run that did nothing |
| **Pages** | Failed fetches, endless spinners, false "nothing to do", double submits, keyboard and focus, 375, 768 and 1280 pixels wide, console and CSP errors |

Then check the joins: the same finding, asset, date and plan must agree across dashboard, API, email, PDF and CSV.

## Phase 4: test the tests

Choose the code where a silent error does most harm: `findingLifecycle.ts`, `findingsDiff.ts`, `planAccess.ts`, `teamAccess.ts`, `scanJobFailure.ts`, `paymentGrace.ts`, the offensive gate, the Stripe webhook, and Threat Watch version matching.

- For each, make 5 to 10 small deliberate changes, one at a time: flip a comparison, drop an owner filter, return early, ignore an error. Run its tests. Any change that survives is a gap: add a test that catches it. **Restore each change at once and confirm with `git diff`.**
- For pure functions, write generated-input tests with a fixed seed. Check rules such as: diffing a scan with itself gives no changes; finding order doesn't change the score; a check that errored never resolves a finding.
- Scripts, page files and admin tabs are outside the coverage figure. Look there on purpose.

## Phase 5: prove, then fix

A bug is **confirmed** only with a failing test or a reproducible run against real code. Otherwise it is **suspected**.

For each confirmed bug:

1. Write the test and see it fail for the right reason.
2. Fix the root cause with the smallest safe change.
3. See it pass, and run the neighbouring tests.
4. Search for the same cause elsewhere and fix or list each case.
5. Follow the matching project rule: `secondAccount.db.test.ts` for routes taking an ID, `rls.db.test.ts` for tables, bench fixtures for path checks.

Fix P0, P1 and P2. List P3 unless the fix is trivial and sits in code you are already changing. No unrelated refactoring.

| Priority | Meaning |
|---|---|
| P0 | Cross-account access, sign-in bypass, attack traffic outside scope, unrecoverable data loss |
| P1 | A customer told they are safe when unchecked, wrong billing or access, a core workflow broken |
| P2 | Recoverable failure, wrong state or message, limited cases |
| P3 | Cosmetic or very rare |

**A confirmed P0:** stop hunting and tell the owner at once, privately.

## Phase 6: attack your own work

- Review the full diff as a hostile reviewer. Did a fix turn a harmless blank into a broken page? Can a retry now repeat an email or charge? Does stricter error handling block a route that should degrade?
- Give one fresh reviewer agent the diff and the bug descriptions, but not your reasoning. Settle each objection with a test.
- Rerun every Phase 0 check, plus `npm run bench` if scanner code changed. Compare with the baseline and explain each difference.

## Agents

Do the work yourself by default. Use read-only agents for wide sweeps, at most three at once, each with one family or product, and check every claim they return. Only the main session edits files.

## Output

Write `docs/quality/BUG-HUNT-REPORT.md`. Keep a running log in the scratchpad so nothing is lost if the session ends early.

1. **Summary:** what was found, fixed and left, in ten lines or fewer.
2. **Baseline and final checks:** command, exit code, passed, failed, skipped, coverage. Say what wasn't run and why.
3. **Confirmed bugs:** ID, product, priority, customer impact, cause, `file:line`, how reproduced, fix, test.
4. **Suspected, not proved:** what would settle each one.
5. **Past fixes rechecked:** PR, verdict, evidence.
6. **Coverage by family and product:** listed, checked, confirmed, dismissed. State plainly what you didn't reach.
7. **Test gaps** left, by risk.
8. **Next ten actions:** what, why, product, how to verify.

Keep security findings out of this file. Write "security items reported privately: N" and give the detail in chat.

## Done when

- Every family and product has a line in section 6, even if it says "not reached".
- Every fix has a test seen failing before and passing after.
- All baseline checks have been rerun, with nothing newly failing.
- `git diff` holds only intended changes: no leftover deliberate faults, no debug output.
- Temporary containers and servers you started are removed.

If you run short of room, finish the current fix, run its tests and write the report with what remains. Never report a check you didn't run as passed.
