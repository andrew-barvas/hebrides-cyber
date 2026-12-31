# Third-party notices

Data and tools this product uses under their own licences, beyond the npm
dependencies listed in `package.json` (whose licences ship with each package).

## retire.js vulnerability repository

- **Used by:** `src/lib/scanners/retireJs.ts` (client-side JavaScript library
  detection and vulnerability matching).
- **Source:** https://github.com/RetireJS/retire.js, file
  `repository/jsrepository.json`, pinned to the commit in
  `RETIRE_DATA_COMMIT`. Fetched at scan time. The only copy in this
  repository is `bench/fixtures/retire-subset.json` (the jquery, jquery-ui
  and lodash entries, without the fields we don't use), which keeps the accuracy benchmark offline.
- **Licence:** Apache License 2.0. Copyright the retire.js authors (Erlend
  Oftedal and contributors). https://www.apache.org/licenses/LICENSE-2.0
- **Changes:** none to the data. We read its extractors and vulnerable
  version ranges; the matching code is our own.

## badsecrets

- **Used by:** `src/worker/tools/badsecrets.ts` (known framework secret keys).
- **Source:** https://github.com/blacklanternsecurity/badsecrets, PyPI
  `badsecrets==1.2.0`, installed into its own virtualenv on the scan worker.
- **Licence:** GNU Affero General Public License v3.0 (the repository's
  LICENSE file; its `pyproject.toml` declares GPL-3.0). Copyright Black
  Lantern Security.
- **How it is used:** run unmodified as a separate program and called as a
  subprocess; never modified, imported, linked or redistributed. Its source
  is available at the link above.

## FIRST CVSS 4.0 calculator

- **Used by:** `src/lib/cvss.ts` (CVSS 4.0 base scores for engagement findings).
- **Source:** https://github.com/FIRSTdotorg/cvss-v4-calculator at commit
  `c5b0d409ae9f57c44264c6ce5f27d89298e1d32a`.
- **Licence:** BSD-2-Clause, below.
- **Changes:** 60 of the 270 scores in its table are kept, the ones a base vector
  needs, with its severity depths. The scoring code is our own.

```text
Copyright (c) 2023 FIRST.ORG, Inc., Red Hat, and contributors

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## Scan-worker binaries

The scheduled scan workers install third-party tools (nuclei, subfinder,
httpx, katana, gitleaks, trivy, opengrep, zizmor, ffuf, gospider, kiterunner, nmap,
sqlmap, commix, testssl.sh, OWASP ZAP), each run as a separate program under its
own licence; see `docs/SCANNER-INVENTORY.md`. How each is pinned in
`.github/workflows/scheduled-scans.yml`: release binaries by version and SHA-256;
PyPI packages (sqlmap, zizmor, arjun, badsecrets) by exact version; git-cloned
tools (commix, testssl.sh, WhatWaf, CMSmap) by release tag or commit; ZAP by
image digest; nmap and hydra come unpinned from the runner's signed apt
repository. `scanner-tool-updates.yml` keeps the automated pins current. No rules are copied from
semgrep-rules or opengrep-rules (see CLAUDE.md, SAST).
