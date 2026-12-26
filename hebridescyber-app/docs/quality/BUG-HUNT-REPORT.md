# Bug hunt report, December 2026

What was run: the prompt in [BUG-HUNT-PROMPT.md](BUG-HUNT-PROMPT.md), on commit `76f0a2d5`.

## 1. Summary

- 35 bugs confirmed, fixed and tested: 14 P1 and 21 P2. No P0 was found.
- The worst pattern: a check that got no answer was stored as "nothing found". Open findings were then marked fixed, their tickets closed and the score raised, when nobody had looked.
- The next worst: a failed database read treated as "there isn't any", in 37 places that earlier fixes had missed.
- Daily scans of a site with no scan window ran every other night. They now run every night, so expect more scans. Master fixed this too (#493) while the hunt was under way, along with old uptime answers (part of B30) and unchecked devices (part of B27, #495). Master's versions are the ones kept.
- Billing: late Stripe events could bring back a cancelled plan, and a second open checkout could also be paid.
- 10 past fixes were undone one at a time. The tests caught all ten. Three had left the same cause elsewhere (section 5).
- 79 deliberate faults were made in critical code. 23 went unnoticed at first; tests now catch 20, and the other 3 change nothing.
- 14 items are left for a decision or a larger change (section 4).
- Security items reported privately: 4. All four are fixed in this change.

## 2. Baseline and final checks

Run on Windows with Node 22.13.1. "Before" is `76f0a2d5`; "after" is this change on that commit. It was then moved onto a newer master and every check was run again: the pull request has those figures.

| Check | Before | After |
|---|---|---|
| `npm run lint` | exit 0: 0 errors, 86 warnings | exit 0: 0 errors, 86 warnings |
| `npx tsc --noEmit` | exit 0 | exit 0 |
| Unit tests, 6 parts | 10,757 passed, 67 skipped, 0 failed; exit 1 because 6 test workers didn't start | exit 0: 11,235 passed, 67 skipped, 0 failed |
| Coverage: statements, branches, functions, lines | 89.8, 83.3, 91.8, 92.0 (11 files didn't run) | 92.1, 85.4, 93.1, 94.2 (floors: 90.7, 84.1, 91.9, 92.7) |
| `npm test` (browser tests) | exit 0: 237 passed | exit 0: 237 passed |
| `npm run test:db`, Postgres 16 | exit 0: 741 passed, 406 skipped | exit 0: 741 passed, 406 skipped |
| `npm run bench` | exit 0: PASS | exit 0: PASS, same figures |

- **An earlier full run had 2 failures,** both in `ExposureExplorer.test.tsx` and both just over their 5-second limit while the machine was busy. They passed alone and in the final run, but may do the same on a slow CI machine.
- **The first browser run after the change had 3 failures.** Two causes, both in the tests' fake database: it ignored "rows after this one", and one scan had no owner. Both now behave like the real thing.
- **Not run:** the 406 skipped database tests need PostgREST, which isn't on this machine; CI runs them. The Go agent's tests need Go. No scan of any real site was made.

## 3. Confirmed bugs

Each has a test that was seen failing on the old code and passing on the new. P1 means a customer could be told they were safe when unchecked, billed or given access wrongly, or lose a core workflow. Line numbers are where the fix starts. "Everywhere" fixes name the main files only.

| ID | Product | Priority | What went wrong | Where | Test |
|---|---|---|---|---|---|
| B01 | Scheduling | P1 | A site set to scan daily with no scan window was scanned every other night, because last night's scan was a few minutes "too recent" | `src/lib/scanCadence.ts` (`NIGHTLY_SLACK_MS`, from #493) | `enqueue-scheduled-scans.test.ts`, `scanWindows` |
| B02 | Scanner | P1 | A check that got no answer (timeout, outage page, 429, 5xx, Cloudflare 52x) was stored as "checked, nothing found", so open findings were marked fixed and their tickets closed: headers, crawl, browser, recon, takeover, deep TLS, sessions, tokens, badsecrets | `src/lib/scanners/httpProbe.ts:94`, `headers.ts:358`, `crawler.ts:124`, `playwright.ts:167`, `recon.ts:152`, `takeover.ts:183`, `deepTls.ts:695`, `src/worker/tools/sessionCheck.ts:83`, `jwtAnalysis.ts:219`, `badsecrets.ts:170` | `unreadIsNotClean.test.ts`, `noAnswer.contract.test.ts` |
| B03 | Scanner | P1 | A tool that stopped early or left a damaged report counted as a clean run: nuclei, WPScan, nmap, gitleaks | `src/worker/tools/nuclei.ts:261`, `wpscan.ts:122`, `nmap.ts:104`, `networkExposure.ts:202`, `src/lib/scanners/secretScan.ts:369` | `unreadIsNotClean.test.ts`, `secretScan.test.ts` |
| B04 | Scanner | P1 | A refused cloud credential, or one unreadable lockfile, read as a clean account or repository | `src/lib/scanners/cloudPosture.ts:141`, `dependencyManifest.ts:438`, `dockerBaseImage.ts:318` | `unreadIsNotClean.test.ts`, `cloudPosture.test.ts` |
| B05 | Scanner | P2 | Sites that answer every address with one page, or send you home, were reported as exposing `readme.html`, `debug.log`, `xmlrpc.php`; real XML-RPC (which answers 405) was missed | `src/lib/scanners/webapp.ts:327` | `webapp.test.ts` |
| B06 | Scanner | P1 | An open critical "bucket policy allows public access" closed as fixed when the bucket's own protection was then removed | `src/lib/scanners/cloudPosture.ts:166` | `cloudPosture.test.ts` |
| B07 | Scanner | P2 | Token and repository-secret findings changed identity every scan, so they were "new" and "fixed" each time; two redacted secrets in one file became one | `src/worker/tools/jwtAnalysis.ts:100`, `src/lib/scanners/secretScan.ts:297` | `jwtAnalysis.test.ts`, `secretScan.test.ts` |
| B08 | Scanner | P2 | Version comparison: "3" counted as equal to 3.0.1; a release candidate counted as newer than its release | `src/lib/scanners/retireJs.ts:110`, `src/lib/cveIndex.ts:180` | `retireJs.test.ts`, `cveIndex.test.ts` |
| B09 | Scanner | P2 | Cookies were split at the comma inside their expiry date | `src/lib/scanners/headers.ts:23` | `headers.test.ts` |
| B10 | Findings | P1 | When the scan history couldn't be read, findings were recorded as first seen today, which resets fix deadlines | `src/lib/findingLifecycle.ts` (`loadHistory`) | `failedReadIsNotNone.test.ts` |
| B11 | Findings | P2 | When the last scan couldn't be read, everything was reported as new, or nothing was | `src/lib/scanReport.ts:112`, `src/lib/scanAlerts.ts:51`, `scanCompletionEmail.ts:21` | `failedReadIsNotNone.test.ts` |
| B12 | Billing | P1 | Stripe events that arrive late could bring back a cancelled plan, put a paid one back to past due, or start a grace period after the payment went through | `src/pages/api/stripe/webhook.ts:95`, `:302`, `:352` | `stripe/webhook.test.ts` |
| B13 | Billing | P1 | A checkout left open in another tab could be paid as well as a new one, charging twice | `src/pages/api/stripe/create-checkout-session.ts:60` | `create-checkout-session.test.ts` |
| B14 | Billing | P1 | Erasing an account didn't check Stripe when our own record said "cancelled", so a live subscription could go on billing | `src/lib/accountErasure.ts:169` | `accountErasure.test.ts` |
| B15 | Billing | P2 | The portal said "no subscription" when the read failed; the admin page showed £0 income | `src/pages/api/stripe/customer-portal.ts:30`, `src/pages/api/admin/metrics.ts:24` | `customer-portal.test.ts`, `metrics.test.ts` |
| B16 | Scanner | P2 | Recording a site sign-in again could wipe the stored two-step code secret for that site, when the old one couldn't be read | `src/pages/api/account/record-login.ts:111` | `record-login.test.ts` |
| B17 | Scanner | P2 | Domain proof: "verified" was shown though it wasn't saved | `src/pages/api/verify-ownership.ts:75` | `verify-ownership.test.ts` |
| B18 | Scanner | P2 | "Scan not found" when the database was down, and the API could start a second scan | `src/pages/api/run-scan.ts:182`, `v1/scans.ts:125` | `run-scan.test.ts`, `v1/scans.test.ts` |
| B19 | Scanner | P2 | An admin's cancel marked the scan failed while its worker carried on; a scan whose job had failed could stay "running" for good | `src/pages/api/admin/scans.ts:78`, `src/lib/scanCancel.ts` | `admin/scans.test.ts`, `scanCancel.test.ts` |
| B20 | Lookout | P1 | A report drafted when the findings couldn't be read said nothing needed fixing | `src/lib/lookoutReports.ts:67` | `lookoutReports.load.test.ts` |
| B21 | Reports | P2 | Reports, digests and the evidence pack were built from failed or cut-short reads; the next send date could be lost | `src/lib/scheduledReports.ts:51`, `evidencePack.ts:240`, `monthlyDigest.ts:120`, `weeklyFixEmail.ts:247`, `src/scripts/send-scheduled-reports.ts:28` | `reportDates.test.ts`, `failedReadIsNotNone.test.ts` |
| B22 | Reports | P2 | A monthly report due on the 31st slipped to 3 March; changing how often a report is sent didn't move the next one; daily reports drifted later | `src/lib/scheduledReports.ts:56`, `:465` | `reportDates.test.ts` |
| B23 | Alerts | P2 | Alert settings that couldn't be read counted as "no alerts wanted", with nothing logged: Slack, Teams, on-call, webhooks, SIEM, uptime | `src/lib/scanAlerts.ts:16`, `oncallAlerts.ts:34`, `webhooks.ts:173`, `siemIntegration.ts:112`, `uptimeAlerts.ts:40` | `failedReadIsNotNone.test.ts`, `uptimeAlerts.test.ts` |
| B24 | Many | P2 | Lists over 1,000 rows were cut short without a word: phishing results and retention, Threat Watch, devices, scheduled reports, questionnaires, assets | `src/lib/phishing/events.ts:144`, `threatWatch/alerts.ts:593`, `deviceAgent/matchJob.ts:34`, `questionnaire/store.ts:146`, `estateMap.ts:152` | `pastTheFirstPage.test.ts` |
| B25 | Threat Watch | P1 | "Fixed" was claimed because a different product in the same threat was safe, or because a version range couldn't be compared | `src/lib/threatWatch/engine.ts:119`, `reconcile.ts:114` | `reconcile.test.ts` |
| B26 | Kit watch | P1 | An alert marked as updated stayed closed though the new version still had the flaw | `src/lib/kitWatch/job.ts:130` | `kitWatch/job.test.ts` |
| B27 | Kit watch | P2 | Only the first end-of-life notice was ever sent; devices never checked were described as having no known issues | `src/lib/kitWatch/job.ts:111`, `service.ts:188` | `kitWatch/job.test.ts`, `service.test.ts` |
| B28 | Device agent | P1 | The 14-day patching clock started again after any failed update listing; an operating system we couldn't place "passed" | `src/lib/deviceAgent/patchRule.ts:119`, `matching.ts:377` | `patchRule.test.ts` |
| B29 | Questionnaires | P1 | "Yes, we found no problems" was drafted when the findings couldn't be read; an answer about data in transit was reused for data at rest | `src/lib/questionnaire/evidence.ts:110`, `reuse.ts:43` | `questionnaire/evidence.test.ts`, `reuse.test.ts` |
| B30 | Pulse, assets | P2 | Uptime answers days old were shown as now; certificate days were counted from the scan, not today | `src/lib/pulse.ts` (`countUptime`, from #493), `estateMap.ts:46` | `pulse.test.ts`, `estateMap.test.ts` |
| B31 | Public profile | P2 | A site was "not checked recently" when the account had 50 newer scans of other sites, or when the read failed | `src/lib/securityProfile.ts:90` | `securityProfile.test.ts` |
| B32 | Trust documents | P2 | Two clicks could both decide a request and both send an email | `src/pages/api/trust-documents/requests/[id].ts:45` | `trust-documents/owner.test.ts` |
| B33 | AI wording | P2 | A suggested fix that was cut off part-way was shown as complete | `src/lib/aiRemediation.ts:69` | `aiRemediation.test.ts` |
| B34 | Pages | P2 | Failed loads looked like "no scans", "no plan" or an unanswered questionnaire; failed saves looked saved | `src/components/app-shell/AppShell.tsx:67`, `src/app/dashboard/page.tsx:65`, `src/components/CeAssessment.tsx:63`, `FleetOverview.tsx:91`, `DiffView.tsx:67`, `ConnectRepo.tsx:129`, `MonitoredTargets.tsx:180` | `failedLoads.test.tsx` and each component's test |
| B35 | Pages | P2 | A team member's own scans were compared with the team owner's scans of the same site | `src/lib/clientScanHistory.ts:64` | `clientScanHistory.reads.test.ts` |

### Tests changed because they expected the bug

- `enqueue-scheduled-scans.test.ts`: a site with no window, scanned 20 hours ago, was expected to wait another night.
- `cloudPosture.test.ts`, `deepTls.test.ts`: a failed look was expected to be "checked".
- `headers.test.ts`: expected cookies split inside their expiry date.
- `accountErasure.test.ts`: expected Stripe not to be asked about a subscription we had as cancelled.
- `admin/scans.test.ts`: expected an admin's cancel to mark the rows and leave the worker running.
- `lookoutReports.load.test.ts`: expected a report to be drafted without its findings.
- `scheduledReports.run.test.ts`: expected each report to go out later than the last.
- `uptimeAlerts.test.ts`, `admin/customers.test.ts`: expected a failed read to pass quietly.

## 4. Suspected, not proved, or left for the owner

| Item | Why it is here | What would settle it |
|---|---|---|
| A leftover Stripe event (a cancellation or failed payment) can remove a plan an admin granted by hand | Whether a gifted plan should outlive Stripe is a product decision | Owner decides; then ignore Stripe events on admin-granted plans, with a webhook test |
| A ticket isn't closed if the tracker was down on the day its finding was fixed | I wrote a retry and took it out: a finding merged into another tool's looks the same in the record as one that was fixed, so the retry could close tickets for live problems | A stored reason for each resolution (needs a migration) |
| On a site whose front page always answers 403, header findings can't close; the same goes for a linked page that always answers 403 and that page's findings | Chosen on purpose: a firewall's refusal says nothing about the site. The other way round marked real problems fixed | Store the kind of page each finding was seen on |
| Repositories over about 500 MB are scanned to a limited depth, so an old secret can drop out of view and read as fixed | Was so before this work | Mark secrets as not checked when the clone is shallow |
| Two subscriptions already paid for one account aren't undone | New ones are now prevented; refunds are a person's decision | A Stripe search for customers with two live subscriptions |
| Kit watch: correcting a wrong product leaves the wrong product's alerts open | Closing them would count as "fixed within 14 days" evidence | A "not applicable" state (needs a migration) |
| Device agent (Go, not released): a failed `dnf updateinfo` is reported as "checked"; one control character in a program name rejects the whole report; RHEL, CentOS and Fedora have no flaw data yet can pass; devices added before the agent's release expire after 30 days without saying so | Read in the code only: Go isn't installed on this machine | Run `go test` with a failing `dnf`, then set `pending_updates_checked=false` |
| Questionnaires: a reviewer can accept wording that changed since they loaded the page | No version is sent with the acceptance | Send the wording's version and answer 409 if it moved |
| A pen-test finding that comes back gets no new ticket once the old one is closed | Reopen or raise a new one is a product choice | Owner decides |
| The monthly digest keeps no "sent" marker, so a rerun repeats it | Needs a column | A migration, and a test that runs it twice |
| `v1/scans`: two requests at the same moment can queue two scans of one site | Needs a database rule to be safe | A unique partial index and a two-connection test |
| `isDomainVerified` answers "no" when the read fails | It fails safe, but tells customers to verify again. The offensive gate uses it, so it was left alone | Owner agrees the change |
| `FleetOverview` reads only the 200 newest scans; recon stops at 50 names without saying so | Real limits, unlikely at today's size | A test with a large account |
| Some calls that carry on after an error on the scan page say nothing | Cosmetic today | Go through each catch on that page |

## 5. Past fixes rechecked

Each fix's source was undone in a scratch copy, leaving its tests, and the tests were run. All ten failed, so all ten fixes are held in place. Where later work overlapped, part of the old code couldn't be put back (marked "partly undone"), so some of those failures come from the mixture.

| PR | What it fixed | Tests failing when undone | Verdict |
|---|---|---|---|
| #485 | Known-exploited flaws on Linux devices | 8 of 40 | Resolved |
| #484 | Pulse history, findings seen again, paused sites | 21 of 216 | Resolved |
| #479 | Scans left hanging, yearly retests, saved searches | 13 of 171 (partly undone) | Resolved |
| #465 | End-of-life findings when software wasn't read | 3 of 16 | Resolved |
| #462 | A failed read stops a scan early | 19 of 78 (partly undone) | Partly: the same cause was still in 37 other reads, now fixed |
| #460, #452 | A check that got no answer leaves findings open | 74 of 277, 75 of 239 (partly undone) | Partly: the same cause was still in the extended tools, cloud, repository and crawl checks (B02 to B04) |
| #454 | A failed read in the API is an error | 42 of 277 (partly undone) | Partly: jobs, emails and pages had the same cause (B10, B11, B20 to B24, B34) |
| #444 | The digest counts a fix only if the scan could have seen it | 9 of 19 | Resolved |
| #442 | A customer's own check is fixed only when it ran | 94 of 282 (partly undone) | Resolved |

About 180 commits in the history are fixes. These ten were chosen as the most recent and the most harmful if wrong. The others weren't rechecked one by one.

## 6. Coverage

### By family

| Family | Looked at | Outcome |
|---|---|---|
| A. A failed read treated as "nothing there" | Every read in `lib`, `worker`, `scripts` and `pages/api` that ignores its error (127), plus the dashboard's own reads | 37 fixed and the count lowered to 85 in `ignoredReadErrors.baseline.json`. The other 85 were ranked by harm, not proved one by one |
| B. "Couldn't check" treated as "clean" | Every base check and the extended tools' result handling: 20 leads | 19 fixed. Left: identity changes in the look-alike package check |
| C. Row limits | Unpaged reads of tables that grow | Phishing, Threat Watch, devices, reports, questionnaires, assets and admin income fixed. Some kit watch and admin counts left (P3) |
| D. Ownership | Routes taking an ID, with the second-account tests | Security findings go to the owner, not in this file |
| E. Plan and entitlement | `planAccess`, grace period, webhook, monitored-site limits | Fixed: the browser counted a team's sites towards a member's own limit |
| F. Races and repeats | Stripe events, scan cancel, trust documents, checkout, tickets, phishing sends | 5 fixed, 3 left (section 4) |
| G. Half-saved writes | Domain proof, monitored sites, phishing, alerts | Fixed where the customer was told it had saved |
| H. Finding identity | JWT, gitleaks, scan comparison | 3 fixed. WPScan theme, CMSmap and JavaScript-secret findings can share an id: left |
| I. Time | Windows, report dates, certificate days, 14-day clock | 6 fixed |
| J. Tools and processes | nuclei, WPScan, nmap, gitleaks, testssl, badsecrets | 6 fixed. Strix and Cairn finishing with no output: not proved |
| K. Hostile or odd input | Webhook addresses, CSV, catch-all sites, cut-off AI replies | 2 fixed. The device agent's control characters are left |
| L. Tests that can't fail | See sections 5 and 7 | |

### By product

| Area | Reached |
|---|---|
| Scanner | Yes, in depth |
| Findings and work list | Yes: history, comparison, tickets, assignment reads |
| Lookout | Drafting and scheduling. Analyst editing screens not reached |
| Exploit | Gate, cancel and stop paths read and fault-tested with fakes. No tool was run |
| Threat Watch, kit watch | Yes |
| Pulse, assets | Yes |
| Device agent | Server side yes. The Go program by reading only |
| Phishing awareness | Results, retention, training and job repeats |
| Accounts and billing | Yes |
| AI wording and triage | Suggested fixes. Injected instructions in scanned content not tested |
| Scheduled jobs | Scan queueing, reports, digests, uptime, domain re-checks. Newsletter and blog jobs not reached |
| Pages | Failed loads and saves on the dashboard. Screen widths, keyboard use and console errors only as far as the browser tests go |

## 7. Test gaps

**Found and closed.** 79 faults were made one at a time in finding history, scan comparison, plan and team access, failed jobs, payment grace, the offensive gate, the Stripe webhook and Threat Watch matching. The 20 that now have tests were mostly:

- team access, where the fakes ignored every filter (`teamAccess.rows.test.ts` uses rows that are really filtered);
- a failed job being tried again while something else changes it (`scanJobFailure.test.ts`, new);
- version ranges that couldn't be compared, or that only sometimes apply.

The three still unnoticed change nothing: a role that doesn't exist, a second filter on ids that are already unique, and leaving out later scans when the earliest is what's wanted.

Tests with generated input (`generatedFindings.test.ts`, 5 rules with 400 rounds each, fixed seed) found no new bug.

**Still open, by risk:**

1. The Go device agent has had no fault testing.
2. Many API tests use fakes that ignore filters. The second-account database tests cover ownership, but need PostgREST, so only CI runs them.
3. 85 reads still ignore their error.
4. Scripts and admin tabs are outside the coverage figure. Only the ones listed in section 3 were tested.
5. No test runs a nightly job twice at once, apart from scan claiming.

## 8. Next ten actions

| # | What | Why | Product | How to verify |
|---|---|---|---|---|
| 1 | Merge and deploy this change in one sitting | It includes security fixes, and the repository is public | All | The checks in section 2, then CI |
| 2 | Read the first nightly run's log | 14 P1 fixes change what jobs and scans record | All | No warnings about sites that couldn't be read |
| 3 | Watch the first night's scans | Sites with no window now scan every night, so there will be more scans | Scanner | Count scans per daily site after two nights |
| 4 | Look for customers with two live subscriptions | An old double checkout can't be seen from here | Billing | A Stripe search |
| 5 | Decide what happens to gifted plans when Stripe sends an event | Section 4 | Billing | Webhook test |
| 6 | Fix the Go agent's failed-update report before release | It can say "up to date" unchecked | Device agent | `go test` |
| 7 | Add a "sent" marker for the monthly digest | A rerun repeats the email | Reports | Run it twice |
| 8 | Add a "not applicable" state for kit alerts | Wrong products leave alerts open | Kit watch | Change a product and look |
| 9 | Work through the other 85 ignored read errors | Same cause as most of this report | All | The count in `ignoredReadErrors.baseline.json` falls |
| 10 | Rerun the deliberate faults after each big change to billing or finding history | It shows what the tests can't see | All | No surviving faults |
