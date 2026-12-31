# Scanner toolchain roadmap

**Date:** 2026-12-31. From the audit in [`../security/`](../security/SCANNER-UPGRADE-REPORT.md), most valuable
first. Everything here is free to run. Nothing needs a new service, queue or paid licence.

| # | Item | Why | Needs | Size |
|---|---|---|---|---|
| 1 | Move ZAP to 2.17.1 | The one update that is due and not done | Its real-binary test in `tool-integration.yml`; three files hold the pin | Small |
| 2 | Retire the four unmaintained tools | No releases since 2019 to 2021 | A decision on draft PR 373; WAFW00F is the candidate to replace WhatWaf | Medium |
| 3 | Show "our checks changed" beside a new finding | `toolchain` is now stored, so a report can say whether the site or the scanner changed | Comparing it between two scans in `findingsDiff.ts` | Medium |
| 4 | Lock files in subfolders | A repository with several apps is only read at its root | Extending `dependencyManifest.ts`, with a limit on files read | Medium |
| 5 | Benchmark the extended tools | `npm run bench` measures our own checks only | Recorded output from the real tools against the test app | Medium |
| 6 | Current web server versions | Lookups cover out-of-date branches only | `cveIndex.ts`, keeping the "packaged by a distribution" caution | Medium |
| 7 | Library version from a package CDN address | `/npm/lodash@4.17.20/` names it exactly, but only the first 10 scripts are read | One rule in `retireJs.ts`, using the data's npm names | Small |
| 8 | DANE/TLSA check | Not covered by any check | One lookup in `dns.ts` | Small |
| 9 | Test an API against its own schema (Schemathesis) | The largest API gap | OT-13, and endpoints the customer approves | Large |
| 10 | Azure and Google Cloud identity checks | Prowler supports both; we run AWS only | Read-only access the customer agrees to | Large |

## Decided against for now

| Idea | Why |
|---|---|
| Updating nuclei templates as each scan starts | Two scans of one site could differ with nothing to show why. The weekly job moves the pin |
| A lower request rate for naabu | It connects to ports, not pages; no measurement shows a problem |
| A new shared finding format | `Finding` already carries what is needed |
| Another TLS, dependency, IaC or secret scanner | Each repeats one we run; see [`../security/SCANNER-TOOL-EVALUATION.md`](../security/SCANNER-TOOL-EVALUATION.md) |
