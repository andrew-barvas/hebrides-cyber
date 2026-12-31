# Scanner tool evaluation

**Date:** 2026-12-31. Licences and releases read from the GitHub and PyPI APIs on this date. What each
existing check does is in [`../SCANNER-INVENTORY.md`](../SCANNER-INVENTORY.md); tools rejected on
2026-11-01 are listed there and are only repeated here when something changed.

## How the scores work

Each candidate gets 0 to 5 per criterion, judged against what our scanner already does, not against what
the tool can do in general. The scores are judgement; the release dates and licences beside them are not.

| Criterion | Weight |
|---|---|
| Coverage we don't have | 25% |
| Accuracy and evidence | 20% |
| Maintenance and security | 15% |
| Ease of integration | 15% |
| Running cost | 10% |
| Speed | 10% |
| Commercial suitability (licence) | 5% |

A high score is not enough to be added. A tool that sends test input waits while active testing is switched
off (OT-13), and a tool that finds only what we already find is rejected whatever it scores.

## Decisions

| Tool | Area | Licence | Latest release | Cov / Acc / Maint / Integ / Cost / Speed / Lic | Score | Decision | Why |
|---|---|---|---|---|---|---|---|
| SSLyze | TLS | AGPL-3.0 | 7.1.0 (2026-12-28) | 1 / 5 / 5 / 4 / 5 / 4 / 2 | 72 | **REJECT** | Repeats testssl.sh |
| OSV-Scanner | Dependencies | Apache-2.0 | v2.8.1 (2026-12-22) | 1 / 4 / 5 / 4 / 5 / 4 / 5 | 71 | **REJECT** | `dependencyManifest.ts` reads 12 lock-file formats against the same data |
| Schemathesis | API | MIT | v4.36.5 (2026-12-22) | 4 / 3 / 5 / 2 / 4 / 2 / 5 | 70 | **DEFER** | Needs active testing (OT-13) |
| checkdmarc | DNS | Apache-2.0 | 6.0.4 (2026-10-13) | 1 / 4 / 4 / 4 / 5 / 4 / 5 | 68 | **PILOT** | As a reference in our own tests, not in scans |
| Grype and Syft | Dependencies | Apache-2.0 | v0.124.0, v1.58.0 (2026-12) | 0 / 4 / 5 / 4 / 5 / 3 / 5 | 64 | **REJECT** | Repeats Trivy and OSV |
| Semgrep | Code | LGPL-2.1 | v1.190.0 (2026-12-17) | 0 / 4 / 5 / 4 / 5 / 4 / 3 | 64 | **REJECT** | Opengrep already runs our rules |
| TruffleHog | Secrets | AGPL-3.0 | v3.101.0 (2026-12-22) | 1 / 4 / 5 / 3 / 5 / 3 / 2 | 63 | **REJECT** | Its advantage is using the leaked secret |
| Checkov | Cloud/IaC | Apache-2.0 | 3.4.20 (2026-12-28) | 1 / 3 / 5 / 3 / 5 / 3 / 5 | 62 | **REJECT** | Repeats trivy config |
| WAFW00F | Web | BSD-3-Clause | v2.4.2 (2026-01-26) | 1 / 3 / 3 / 4 / 5 / 4 / 5 | 61 | **PILOT** | Maintained replacement for WhatWaf |
| DNSViz | DNS | GPL-2.0 | v0.11.2 (2026-10-03) | 2 / 4 / 3 / 2 / 5 / 3 / 3 | 60 | **DEFER** | Only useful for diagnosing broken DNSSEC |
| Wapiti | Web | GPL-2.0 | 3.3.8 (2026-12-18) | 1 / 3 / 5 / 3 / 5 / 2 / 3 | 58 | **DEFER** | Active; overlaps ZAP |
| WhatWeb | Fingerprinting | GPL-2.0 | v0.6.4 (2026-04-02) | 1 / 3 / 4 / 3 / 5 / 3 / 3 | 57 | **REJECT** | fingerprint.ts and httpx cover it |
| Nikto | Web | No standard licence shown | 2.6.1 (2026-07-31) | 2 / 2 / 4 / 3 / 5 / 2 / 2 | 55 | **DEFER** | Owner-approved as opt-in; tries lists of paths, so waits for OT-13 |
| dnsrecon | DNS | GPL-2.0 | 1.7.0 (2026-12-03) | 0 / 3 / 5 / 3 / 5 / 3 / 3 | 55 | **REJECT** | dnsx and Subfinder cover it |
| Amass | DNS | No standard licence shown | v5.1.3 (2026-10-25) | 1 / 3 / 5 / 2 / 3 / 1 / 3 | 49 | **REJECT** | Unchanged from 2026-11-01 |
| RESTler | API | MIT | No releases | 2 / 3 / 3 / 1 / 4 / 1 / 5 | 49 | **REJECT** | Heavy; Schemathesis does more for us |
| Internet.nl | DNS/TLS | No standard licence shown | v1.12.2 (2026-12-16) | 1 / 4 / 5 / 1 / 2 / 2 / 2 | 49 | **REJECT** | A whole website to host, for checks we have |
| ssllabs-scan | TLS | Apache-2.0 | v1.4.0 (2016) | 1 / 4 / 1 / 3 / 5 / 1 / 1 | 46 | **REJECT** | Unmaintained; sends the target to a third party |
| Dependency-Check | Dependencies | Apache-2.0 | v13.1.0 (2026-12-13) | 0 / 2 / 5 / 2 / 4 / 1 / 5 | 44 | **REJECT** | Repeats OSV; slow NVD download |
| ScoutSuite | Cloud | GPL-2.0 | 5.14.0 (2024-05-10) | 1 / 3 / 1 / 2 / 4 / 2 / 3 | 41 | **REJECT** | No release since 2024; Prowler covers it |

**Nothing is ADD NOW.** The coverage map ([`SCANNER-COVERAGE-GAP-ANALYSIS.md`](SCANNER-COVERAGE-GAP-ANALYSIS.md))
shows that the gaps left in passive scanning are small and need our own short checks, not another engine.
The best return this time came from the tools already installed; see
[`SCANNER-UPGRADE-REPORT.md`](SCANNER-UPGRADE-REPORT.md).

## Why, for the ones worth a second look

- **WAFW00F** would replace WhatWaf (last release 2019). It identifies a firewall from its answers, but its
  default run also sends attack-like requests, so a pilot must prove a mode that doesn't. Draft PR 373
  already covers the unmaintained tools; decide there.
- **Schemathesis** is the strongest API candidate: it tests an API against its own OpenAPI file. It works by
  sending generated input, so it is active testing by definition. It would run only against endpoints a
  customer has approved.
- **OSV-Scanner** scores well but adds little: `dependencyManifest.ts` already reads 12 lock-file formats and
  asks the same OSV database. The gap is lock files in subfolders, which our own reader can be extended to cover.
- **SSLyze** and **testssl.sh** answer the same questions. testssl.sh is current and already tested.
- **Checkov** and **Trivy** both check infrastructure files. Two engines would double-report every issue.

## Data sources

| Source | State |
|---|---|
| CISA KEV, FIRST EPSS, NVD, OSV | In use on every scan (`threatIntel.ts`, `cvssEnrich.ts`, `osv.ts`) |
| Vendor advisories | In use through Threat Watch ([`../THREAT-WATCH.md`](../THREAT-WATCH.md)) |
| retire.js data | In use for browser libraries (`webapp.ts`) |
