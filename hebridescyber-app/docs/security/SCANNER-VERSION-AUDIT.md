# Scanner version audit

**Date:** 2026-12-31. Our versions come from `docker/scan-tools.sh`, the only place they are set. Upstream
versions and dates come from the GitHub and PyPI APIs on this date. **This is a snapshot:** the weekly
`scanner-tool-updates.yml` job keeps the versions current, so read `scan-tools.sh` for today's.

The house rule is to wait until a release is 14 days old. "Waiting" means that rule is holding it.

| Tool | Ours | Latest | State |
|---|---|---|---|
| nuclei | 3.11.1 | 3.11.1 (2026-08-08) | Current |
| nuclei templates | 10.5.4 | 10.5.5 (2026-12-27) | Waiting |
| subfinder, httpx, katana, naabu | 2.17.0, 1.13.1, 1.9.0, 2.8.0 | Same | Current |
| cdncheck, dnsx, tlsx | 1.4.0, 1.3.1, 1.5.0 | Same | Current; now on the weekly check |
| ssh-audit | 3.9.0 | 4.0.0 (2026-12-25) | Waiting; now on the weekly check |
| Opengrep | **2.2.0** (was 2.1.0) | 2.2.0 (2026-12-16) | Updated in this change |
| ZAP | **2.17.1** (was an image from 2026-10-27) | 2.17.1 (2026-11-29) | Updated after this audit; image built 2026-11-29. Its add-ons and scan rules now come from the image and only change with it |
| testssl.sh | 3.2.5 | 3.2.5 | Current |
| Trivy, Gitleaks, ffuf | 0.77.0, 8.30.1, 2.3.0 | Same | Current |
| zizmor | 1.33.1 | 1.34.0 (2026-12-29) | Waiting |
| Prowler | 5.54.0 | 5.55.0 | Update already open (PR 567) |
| dalfox | 3.3.0 | 3.4.1 (2026-12-31) | Waiting; not run while active testing is off |
| commix | 4.1 | 4.2 (2026-12-20) | Waiting; not run while active testing is off |
| sqlmap, arjun, badsecrets, wpscan | 1.10.12, 2.2.7, 1.3.0, 4.2.1 | Same | Current |
| nmap, hydra | From the Ubuntu 24.04 packages | UNKNOWN | Follow the distribution's own updates |
| gospider | 1.1.6 (2021) | Same | **Unmaintained**; see draft PR 373 |
| Kiterunner | 1.0.2 (2021) | Same | **Unmaintained**; see draft PR 373 |
| WhatWaf | 1.9 (2019) | Same | **Unmaintained**; see draft PR 373 |
| CMSmap | A commit from 2021 | Same | **Unmaintained**; see draft PR 373 |

Published advisories were read for every tool above and weighed against how we use it. This repository is
public, so the outcome is not written here (see [`../PRIVATE-DOCS.md`](../PRIVATE-DOCS.md)).

## Detection content that updates on its own schedule

| Content | How it stays current |
|---|---|
| nuclei templates | Pinned, moved by the weekly job after 14 days. A scan can't change them |
| Trivy database | Downloaded when the worker is installed |
| Opengrep rules, nuclei custom checks | Our own, reviewed in this repository |
| retire.js library data | Pinned. It was from 2026-10-15 and nothing tracked it; now 2026-12-11 and moved by the weekly job |
| CISA KEV, EPSS, NVD, OSV, end-of-life dates | Read when a scan runs, or synced nightly |
| WPScan | Read when a scan runs, with our key |
