# Scanner architecture review

**Date:** 2026-12-31. A review, not a second description. How the scanner is wired is in
[`../ARCHITECTURE-NOTES.md`](../ARCHITECTURE-NOTES.md) ("Scanner pipeline", "Scan flow") and
[`../SCANNER-INVENTORY.md`](../SCANNER-INVENTORY.md) section 0.

**Verdict: keep it.** One Postgres queue, one install script, one `executeScan()`. No new queue, service or
Functions app is needed for anything found here.

## Each stage

| Stage | Where | Review |
|---|---|---|
| Request, ownership proof | `/api/run-scan` | Sound |
| Queue, claim, retry, stop | `scan_jobs`, `run-queued-scan-jobs.ts` | Sound |
| Profile and permission | `scanProfiles.ts`, `activeTesting.ts` | Sound; a new tool is off until listed |
| Tool install | `docker/scan-tools.sh` | Sound; now records what really installed |
| Running a tool | `execTool.ts` | Sound: closed input, time limit, stoppable |
| Base and extended checks | `scanners/index.ts`, `runExtendedTools()` | Sound; nuclei's request rate is now capped |
| Tool output to findings | Each wrapper's parser | Nuclei now gives one finding per template, with where it matched |
| Merging duplicates | `findingConsolidation.ts` | Dead entries replaced; names tested against the real templates |
| CVSS, KEV, EPSS | `cvssEnrich.ts`, `threatIntel.ts` | Sound; unknown is never shown as safe |
| Triage, exploitability, score | `scanExecution.ts` | Sound |
| Threat Watch | `threat_watch` in the results | Sound |
| Stored result | `scan_results.results` | Now carries `toolchain` |
| Lifecycle, alerts, tickets | `findingLifecycle.ts` | Sound; a failed check closes nothing |

## What a finding carries

The audit asked whether findings need a new common shape. They don't: `Finding` already has a stable
`checkId`, severity, CVE, CWE, CVSS, KEV/EPSS, evidence and corroboration. Two things were missing, and
both were added without changing a stored field:

- **Where it was seen.** Nuclei findings carry `metadata.matchedAt` (addresses with query strings and
  sign-in details removed) and `metadata.matchers`.
- **What saw it.** `results.toolchain` maps each tool to the version that ran, including nuclei's templates.
  It is kept once per scan, not on every finding. If it is absent, the versions weren't recorded.

## Running third-party tools

| Control | State |
|---|---|
| Pinned by version and SHA-256 | Every release binary; Python packages by version |
| 14-day wait before a new release | `scannerToolUpdates.ts` |
| Every pinned tool on the weekly check or listed with a reason | Now enforced by a test |
| No shell; arguments passed as a list | `execTool.ts` |
| Detection content changes only when reviewed | Nuclei's templates stay on their pin |
| Output treated as untrusted | Parsed as data; nuclei's extracted values are never copied into a finding |
| Isolation | Each worker is a short-lived runner or container |
