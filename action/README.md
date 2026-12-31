# Hebrides Cyber Security Scan

Runs a [Hebrides Cyber](https://www.hebridescyber.co.uk) security scan against a
verified domain and, by default, fails the step if a **new** critical or high
finding was introduced since the previous scan of that target — not on the
existing backlog. Gating on total findings would red-line every pipeline on
its first run; this only cares about what your change actually introduced.

## Usage

```yaml
name: Security
on:
  pull_request:
  schedule:
    - cron: "0 3 * * 1"
permissions:
  contents: read
  pull-requests: write # for the comment

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: andrew-barvas/hebrides-cyber/action@master
        with:
          api-key: ${{ secrets.HEBRIDES_CYBER_API_KEY }}
          target-url: https://staging.example.com
          fail-on: high
          github-token: ${{ secrets.GITHUB_TOKEN }} # optional: comment on the pull request
```

With `github-token`, the pull request gets one comment with the score and what
is new since the previous scan. Later runs update it instead of adding more.

Create an API key under **Dashboard → Integrations → API keys**, one for this
build alone. Choose what the build does and it gets only the permissions that
needs, so a leaked key can do no more:

| `mode` | Choose | Scopes |
|---|---|---|
| `scan` | Scan a site | `scans:read`, `scans:write` |
| `dependencies` | Check dependencies | `scans:read` |
| `parts-list` | Send a parts list | `software:write` |

The target URL must already be a
domain verified on your account — there's no interactive verification step
available to a CI runner.

## Pull-request dependency check (Pro / Agency)

`mode: dependencies` catches a vulnerable package in the pull request that
adds it. It reads each changed lockfile on the PR's base and head, asks
Hebrides Cyber which of the **newly added** packages have known
vulnerabilities (OSV.dev), fails the check at `fail-on` severity, and posts —
then keeps updating — one comment on the PR. Existing vulnerabilities in the
base aren't reported. No GitHub App to install; the comment uses your
workflow's own token.

```yaml
name: Dependencies
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  dependencies:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0 # git must see the PR's base commit
      - uses: andrew-barvas/hebrides-cyber/action@master
        with:
          mode: dependencies
          api-key: ${{ secrets.HEBRIDES_CYBER_API_KEY }}
          github-token: ${{ secrets.GITHUB_TOKEN }}
          fail-on: high
```

Pull requests from forks get a read-only token, so the comment can't be
posted there; the result is still in the job summary and the check still
gates. If a lockfile can't be read or the lookup can't cover everything, the
check **fails** rather than passing as clean (unless `fail-on: none`).
Supported lockfiles are listed under `POST /api/v1/dependency-diff` in
`docs/API.md`. `target-url` isn't used in this mode.

## Send your parts list (Pro and up)

`mode: parts-list` sends the SBOM your build makes to Threat Watch, so the list
there is always the version you ship. We check it straight away, print a short
summary, and check it again about once a day. You're emailed when a flaw in it
is being used in attacks, once for each flaw however often you build.

```yaml
name: Parts list
on:
  push:
    branches: [main] # only what you ship: each run replaces the list
jobs:
  parts-list:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - run: npm sbom --package-lock-only --sbom-format cyclonedx > sbom.json
      - uses: andrew-barvas/hebrides-cyber/action@master
        with:
          mode: parts-list
          api-key: ${{ secrets.HEBRIDES_CYBER_API_KEY }}
          parts-list-file: sbom.json
          parts-list-name: Web shop
```

- The key needs the `software:write` scope, and no other.
- The file is CycloneDX or SPDX 2 in JSON, up to 10 MB. The whole file is sent;
  we keep each part's registry, name and version, and nothing else.
- **It doesn't fail the step unless you set `fail-on`.** A severity counts every
  known flaw in the list, not only new ones. `exploited` counts only flaws used
  in real attacks.
- With `fail-on` set, the step also fails if the list can't be sent, such as a
  file that isn't there or a key without the scope.
- It fails too if our lookup isn't available, or you've sent too many lists this
  hour, unless you set `on-error: warn`.
- Without `fail-on`, all of these are warnings. `result` is `error` and the
  counts are left empty, so it never looks like a clean list.

## Inputs

| Input | Required | Default | Description |
|-------|----------|---------|-------------|
| `api-key` | yes | — | Your Hebrides Cyber API key |
| `mode` | no | `scan` | `scan`, `dependencies` or `parts-list` (see above) |
| `parts-list-file` | parts-list mode | — | Path to the SBOM |
| `parts-list-name` | parts-list mode | — | The list's name in Threat Watch. The same name replaces the list |
| `target-url` | scan mode | — | URL to scan (must already be verified) |
| `github-token` | no | — | Token for the PR comment (`secrets.GITHUB_TOKEN`) |
| `on-error` | no | `fail` | When the check itself can't run: `fail`, or `warn` to let the build go on |
| `sarif-file` | no | — | `scan` mode: also write every finding here as SARIF |
| `fail-on` | no | `high` | Fail on a new finding at or above this severity: `critical`, `high`, `medium`, `low`, or `none` to never fail. In `parts-list` mode the default is `none`, and `exploited` is allowed too |
| `api-base-url` | no | `https://www.hebridescyber.co.uk` | Override for a self-hosted/staging instance |

## Outputs

| Output | Description |
|--------|-------------|
| `result` | `passed`, `findings` or `error` (see below) |
| `score` | Security score, 0–100 |
| `compared-to-previous-scan` | `"true"` if there was a previous scan of this target to diff against, `"false"` for a first scan |
| `new-finding-count` | Findings newly introduced since the previous scan |
| `report-url` | Link to the full report, or the parts list, in the dashboard |
| `known-flaws` | `parts-list` mode: known flaws in the parts checked |
| `exploited-flaws` | `parts-list` mode: how many are used in real attacks. Empty if that isn't known |
| `parts-not-checked` | `parts-list` mode: parts we couldn't check |

## Triaged findings don't fail the build

A new finding you've triaged in the dashboard (or through
`PUT /api/findings/triage`) — marked as an accepted risk / authorised, a
false positive, or snoozed — never fails the step while that decision is in
effect. It's logged as a `::notice::` instead of a `::warning::`. Once a
snooze (or any triage with an expiry) runs out, the finding counts again.
The action reads this from each finding's `triage` field in
`GET /api/v1/scans/{id}`, and re-checks `expires_at` itself.

## When the check can't run

A problem with the check is never reported as a finding:

| What happened | `result` | Exit code | Shown as |
|---|---|---|---|
| Something new at or above `fail-on` | `findings` | 1 | "new findings" |
| A wrong key, an unverified site, a mistake in the workflow | `error` | 2 | "check the settings" |
| Our service or the connection was down, or the scan didn't finish | `error` | 2 | "could not check" |

Starting a scan is tried three times. While it waits for the scan, a lost
connection or a server error is tried again every five seconds, and the step
ends after 12 in a row (about a minute) or after nine minutes in all.

By default the step fails when it couldn't check (in `parts-list` mode, only with
`fail-on` set), because a scan that didn't run isn't a pass. If you'd rather an outage of ours didn't hold up your build,
set `on-error: warn`: the step then warns and goes on, for the last row of the
table only. Use `result` to tell the difference in a later step.

## Findings in GitHub's Security tab

```yaml
      - uses: andrew-barvas/hebrides-cyber/action@master
        with:
          api-key: ${{ secrets.HEBRIDES_CYBER_API_KEY }}
          target-url: https://staging.example.com
          sarif-file: hebrides.sarif
      - uses: github/codeql-action/upload-sarif@v4
        if: always() && hashFiles('hebrides.sarif') != ''
        with:
          sarif_file: hebrides.sarif
```

The job needs `security-events: write`. GitHub code scanning is free on public
repositories and part of GitHub Code Security on private ones.

## First scan of a target

There's nothing to compare against, so the action never fails on a first
scan regardless of what it finds — a `::notice::` is logged instead. Run it
once manually (or let a scheduled run go first) before relying on it to gate
a PR.

## No dependencies

This action has no `node_modules` and nothing to `npm install` — it's a
single script (`index.js`) using Node 24's built-in `fetch`. The only other file,
`package.json`, just pins the module type to CommonJS so the script runs the
same wherever it is checked out, even under a directory whose parent
`package.json` says `"type": "module"`.
