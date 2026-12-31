# Scanner coverage and gaps

**Date:** 2026-12-31. Built by searching the check modules for each kind of weakness, so it says what the
code does today. The checks themselves are described in [`../SCANNER-INVENTORY.md`](../SCANNER-INVENTORY.md).

Active testing is switched off (`src/lib/activeTesting.ts`). "Waits" below means the check exists or is
known, but sends test input, so it can't run until that changes (OT-13).

## Coverage by area

| Area | Covered by | More than one check? | Gap |
|---|---|---|---|
| Security headers, cookies, CSP | `headers`, nuclei, ZAP (passive) | Yes, merged | None found |
| TLS and certificates | `headers`, `testssl.sh`, `tlsx` on other ports, `subdomainCerts` | Yes, by port | HTTP/3 is not looked at |
| DNS and email | `dns` (SPF, DMARC, DKIM, CAA, DNSSEC, MTA-STS, TLS-RPT), `dnsx` (zone transfer) | No | DANE/TLSA and BIMI are not read |
| Exposed files and folders | `exposure`, `directoryListing`, `waybackDiscovery`, nuclei | Yes, now merged by path | None found |
| Software versions with known flaws | `fingerprint`, `eol`, `softwareCveDb`, retire.js data, `networkExposure` | Yes, by CVE | Web server version lookups cover out-of-date branches only |
| Open ports and services | `ports`, nmap, naabu, `ssh-audit` | Yes, merged | None found |
| Subdomains and takeover | Certificate logs, Subfinder, `takeover` | Yes, one replaces the other | None found |
| JavaScript secrets and backends | `jsSecrets`, `backendExposure`, `badsecrets`, `jwtAnalysis` | Little | None found |
| APIs | `apiSpec`, `graphql`, `apiSignedIn` | No | Testing an API against its own schema: waits |
| Injection (SQL, commands, XSS) | sqlmap, commix, dalfox, ZAP, nuclei | Yes | Waits |
| Cross-origin messaging and WebSockets | None | No | **Gap** |
| Host header trust, web cache poisoning | None | No | **Gap**; the safe version needs care, so it waits |
| Dependencies | `dependencyManifest` (12 lock-file formats), Trivy for images | Little | Lock files in subfolders are not read |
| Source code | Opengrep with our 34 rules, zizmor, Gitleaks | No | Languages other than JS/TS, Python and PHP |
| Cloud accounts | `cloudPosture`, Prowler (AWS IAM) | No | Azure and Google Cloud identity settings |
| Microsoft 365, Google Workspace | `m365Posture`, `workspacePosture` | No | See their own docs |

## What this says

1. **Overlap is mostly deliberate** and is folded together by `findingConsolidation.ts`. The exception found
   was nuclei's file findings, which used names nuclei no longer has. Fixed, with a test on the real
   templates so it can't drift again.
2. **The gaps are small checks, not missing engines.** No candidate tool closes more than one of them.
3. **The largest gap is a decision, not a tool.** Injection, API and host-header testing all wait on OT-13.

## Gaps in order of value

| Gap | Best way to close it | Size |
|---|---|---|
| Lock files in subfolders | Extend `dependencyManifest.ts` | Medium |
| DANE/TLSA | One more lookup in `dns.ts`, reported only when a record contradicts the certificate | Small |
| WebSocket and `postMessage` handling | A note from the page's own scripts in `scriptInventory`; low confidence, so information only | Medium |
| Current web server versions | Reuse the local CVE index (`cveIndex.ts`), with the distribution caveat `softwareCveDb.ts` now carries | Medium |
| Azure and Google Cloud identity | Prowler already supports both; needs read-only roles the customer agrees to | Large |
