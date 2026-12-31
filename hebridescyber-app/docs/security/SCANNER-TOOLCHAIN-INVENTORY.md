# Scanner toolchain: what to do with each tool

**Date:** 2026-12-31. This adds only the audit's judgement. For the rest, one place each:

| Looking for | Read |
|---|---|
| Purpose, licence, wrapper, install, which scans run it | [`../SCANNER-INVENTORY.md`](../SCANNER-INVENTORY.md) part A |
| Each check, its id and severity | The same file, part B |
| Versions, release dates, advisories | [`SCANNER-VERSION-AUDIT.md`](SCANNER-VERSION-AUDIT.md) |
| Time limit and arguments | The constants at the top of each wrapper |

"Real test" means a test runs the real program in `tool-integration.yml`, `sast-rules.yml` or both.
"Runs now" allows for active testing being switched off.

| Tool | Runs now | Real test | Overlaps | Action |
|---|---|---|---|---|
| nuclei + templates | Yes, no test payloads | Yes | ZAP, own checks; merged | **RECONFIGURE**, done: pinned templates, capped rate, evidence kept |
| ZAP | Yes, passive only | Yes | nuclei, own checks; merged | **UPDATE** to 2.17.1 next |
| testssl.sh | Yes | Yes | `headers` for the basics; merged | KEEP |
| nmap, naabu | Yes | Yes | Each other, by design | KEEP |
| cdncheck, dnsx, tlsx, ssh-audit | Yes | Install and version | None | KEEP; now on the weekly check |
| Subfinder | Yes | Install and version | crt.sh; replaces it | KEEP |
| httpx | Yes | Yes | `fingerprint`, slightly | KEEP |
| katana | Yes | Yes | gospider | KEEP |
| gospider | Yes | Yes | katana | **REPLACE** with katana, which covers the same job (draft PR 373) |
| badsecrets | Yes | Yes | `jwtAnalysis`, slightly | KEEP |
| Opengrep | Yes, linked repository | Yes | None | **UPDATE**, done: 2.2.0 |
| zizmor | Yes, linked repository | Install and version | None | KEEP |
| Gitleaks | Yes, linked repository | Install and version | None | KEEP |
| Trivy | Yes, linked repository | Install and version | `dockerBaseImage`, slightly | KEEP |
| Prowler | Yes, AWS connected | Install and version | `cloudPosture`; merged | **UPDATE**, open in PR 567 |
| Photon | No, never installed | No | katana | **REMOVE** the wrapper |
| WhatWaf | No | Yes | None | **INVESTIGATE** WAFW00F instead (draft PR 373) |
| Kiterunner | No | Yes | ffuf | **INVESTIGATE** (draft PR 373) |
| CMSmap | No | No | wpscan, nuclei | **REMOVE** (draft PR 373) |
| WPScan | No | Yes | `wpvdb` | KEEP; its licence limits commercial use, see the inventory |
| sqlmap, commix, dalfox, arjun | No | Yes, except commix | ZAP, for some | KEEP, waiting on OT-13 |
| ffuf, hydra | No, Tier A only | ffuf yes, hydra no | None | KEEP, waiting on OT-13 |
| Strix, Cairn | No, never installed | No | None | **INVESTIGATE**: decide whether to keep the wrappers |

Built-in checks (`src/lib/scanners/`): **KEEP**. The accuracy benchmark (`npm run bench`) covers 11 of the
modules on 18 test sites.
