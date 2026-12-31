# Scanner upgrade report

**Date:** 2026-12-31. What the audit changed and what was measured. Active measurements ran against a test
server on the same machine; no outside site was scanned. Reads were made from public release, advisory and
vulnerability services.

Related: [versions](SCANNER-VERSION-AUDIT.md), [coverage and gaps](SCANNER-COVERAGE-GAP-ANALYSIS.md),
[tools considered](SCANNER-TOOL-EVALUATION.md), [each tool's action](SCANNER-TOOLCHAIN-INVENTORY.md),
[architecture](SCANNER-ARCHITECTURE.md), [roadmap](../roadmap/SCANNER-TOOLCHAIN-ROADMAP.md).

**In short:** no tool was added. The tools already installed were finding less than they could, and that is
where the work went.

## What changed

| Change | Before | After | How it was measured |
|---|---|---|---|
| nuclei target address | An address ending in "/" asked for `//.env` and found nothing | Asks for `/.env` and finds it | Real nuclei, test server |
| nuclei templates | Could be replaced as a scan started | Stay on the reviewed version | Real nuclei, version read before and after |
| nuclei request rate | Peak 258 a second, 134 connections | Peak 50 a second, 50 connections | Test server's own count; the same 12 results |
| nuclei scan time | 64 s | 161 s, with the limit raised from 300 to 600 s | The same two runs |
| Repeated findings | 10 for one missing-headers template | 1, listing all 10 | Real nuclei output |
| Merging file findings | Matched on template names that no longer exist | Matches on names checked against the real templates | Integration test |
| Known flaws in old Apache (2.2.15) | 38 real and 12 for other products | 73 real, none for other products | Live NVD answers |
| Known flaws in old PHP (7.4.3) | 30 real and 2 for other products | 30 real, none for other products | Live NVD answers |
| Linux-packaged versions | Same severity as any other | Low, and says why: distributions fix flaws without changing the number | Unit tests |
| JavaScript library data | 2026-10-15, 76 libraries, tracked by nobody | 2026-12-11, 80 libraries, moved weekly | Both files compared: 80 new or corrected ranges |
| Opengrep | 2.1.0 | 2.2.0 | Both versions: 34 of 34 rule tests, the same 84 findings |
| Which versions a scan used | Not recorded | Stored with the result (`toolchain`) | Unit tests |
| Weekly update check | Missed cdncheck, dnsx, tlsx, ssh-audit and the library data | Covers them, and a test fails if a pin is missed | The updater moved the library data itself |

For Apache 2.2.15, the 35 flaws the old lookup never read include 10 scored 9 or more and one that CISA lists
as exploited (CVE-2021-40438). It read only the first 50 answers.

## The cost

A nuclei scan takes about two and a half times as long. That is deliberate: the old rate could trouble a small
website, and the results were the same. Extended scans are scheduled jobs, so nobody waits for them.

## Accuracy benchmark

`npm run bench`: every module 100% precision and 100% recall, before and after. One test page changed: its
"current lodash" was 4.18.0, which npm has since marked as a bad release, so it now uses 4.18.1.

The benchmark covers our own checks, not the installed tools. That is item 5 on the roadmap.

## Checks run

Run on a shared Windows PC with its processor at 100% throughout.

| Check | Result |
|---|---|
| `npx tsc --noEmit` | Exit 0, no errors |
| `npm run lint` | Exit 0: 0 errors |
| Unit tests with coverage, in two halves | 14,106 passed, 8 failed, 78 skipped. Seven of the 8 were time limits and one was a worker process that printed nothing. All 8 passed when rerun, one file with a longer limit |
| Coverage | 93.0% statements, 86.5% branches, 93.9% functions, 95.3% lines: above every limit |
| Real nuclei against the test app | 3 of 3, in 288 s |
| Real nuclei with custom checks | 3 of 3 |
| `npm run bench` | Exit 0, same as before |
| `shellcheck`, `actionlint` | Exit 0 |
| End-to-end tests (`npm test`) | 324 of 324, with a longer build wait and Chromium build 1259, one older than this Playwright asks for |

## Not verified here

- The whole install script on a clean Ubuntu runner. `tool-integration.yml` does that on the pull request.
- A real scheduled scan with these changes. The first one after release should be read for its `toolchain`
  entry and nuclei's time.
- ZAP 2.17.1. It was not updated for that reason.
