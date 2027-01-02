# Abandoned scan tools: keep, replace or drop

Review date: 2026-12-18. Status: **for owner decision**. Nothing in this PR
changes a tool, a pin or a profile.

On 2026-12-18 a version check against upstream found four pinned tools in
`docker/scan-tools.sh` with no release since 2018–2021. This document says, for
each one, what it gives us today, what an already-pinned replacement would
give, what would be lost, and how to migrate without breaking finding history.
Routine pin bumps for the other tools are in PR #372 and are out of scope here.

## Summary

| Tool | Pin | Last release | Recommendation | Urgency |
|---|---|---|---|---|
| CMSmap | commit `59dd0e2` | Oct 2018 | **Drop.** No replacement needed: wpscan and nuclei's CMS tags already cover it | **High.** There is a security concern, recorded privately (see "Security concern" below) |
| WhatWaf | `v1.9` | Dec 2019 | **Replace** with nuclei's `waf-detect` template plus cdncheck, keeping the `whatwaf.*` checkIds | Medium |
| gospider | `1.1.6` | Jun 2021 | **Replace** with katana, after katana gains three things it lacks today (JS endpoints, S3 references, document URLs for metadataLeak) | Medium |
| kiterunner | `1.0.2` | Apr 2021 | **Replace** with ffuf over the same 126-route list. Our use of kiterunner relies on nothing ffuf lacks | Low |

The recommended end state removes two Python installs (WhatWaf and CMSmap, both
`pip install --break-system-packages` into the system interpreter) and two Go
binaries built with Go 1.15–1.16, and adds no new tool: nuclei, cdncheck,
katana, ffuf and wpscan are already pinned and maintained.

## How the evidence was gathered

- Wrappers (`src/worker/tools/<tool>.ts`) and the finding-building code in
  `src/lib/scanExecution.ts` give the checkIds. Every reader of those checkIds
  or of `results.extended.<tool>` was found by grepping `src/`.
- Profiles come from `src/lib/scanProfiles.ts` (`SCAN_PROFILES`,
  `EXCLUDED_FROM_FULL`, `EXPOSURE_TOOLS`).
- `bench/` was checked for coverage. **The bench covers none of the eight tools
  involved.** `bench/expectations/*.json` and `bench/fixtures/sites.ts` test the
  base suite only, so the bench can't show what any of these tools catches. The
  real-binary `*.integration.test.ts` files are the only executable evidence
  for gospider, kiterunner, WhatWaf and katana. CMSmap and wpscan have none.
- Upstream code was read at the pinned refs through the GitHub API: CMSmap
  `59dd0e2`, WhatWaf `v1.9`, the `go.mod` of gospider `v1.1.6` and kiterunner
  `v1.0.2`, and nuclei-templates `v10.5.1`, which is our pinned template set.
- No binary was run for this review, and no CVE scanner was run on the Go
  binaries (no Go toolchain here). "Known issues" below are read from the
  dependency versions in `go.mod`. Before acting on them, confirm with
  `govulncheck -mode=binary` (step 0 of the migration plan).

---

## 1. CMSmap: drop

### What it emits today

| checkId | Severity | Built in |
|---|---|---|
| `cmsmap.vulnerability:<name>` | from the line text, default medium | `scanExecution.ts` ~L704 |
| `cmsmap.misconfiguration:<name>` | medium | same |

- **Profiles:** `cms`, `offensive`, `ai-pentest`. It runs only when the base
  fingerprint detected WordPress, Joomla or Drupal. It is in
  `EXCLUDED_FROM_FULL`, because there is no hermetic CMS target to test it.
- **Readers:** `compliance.ts` (`cmsmap.vulnerability`,
  `cmsmap.misconfiguration`), `fixDifficulty.ts`, `attackMap.ts`
  (`cmsmap.vulnerability` → SERVER_CVE), `remediationText.ts`
  (`cmsmapVulnerabilityRemediation`, `cmsmapMisconfigRemediation`),
  `DashboardPanels.tsx` (the CMS panel reads `results.extended.cmsmap`),
  `extendedToolCheckIds.ts`, and the "WPScan/CMSmap" hint in
  `MonitoredTargets.tsx`.
- **Tests:** unit tests over mocked output only. There is no fixture from a
  real run and no integration test.

### What it actually catches: close to nothing

Reading CMSmap's source at the pinned commit against our wrapper:

1. **The parser looks for output CMSmap never prints.** `parseStdoutFindings`
   treats a line as a vulnerability if it starts with `[!]` or contains
   `vulnerability` or `exploit`. CMSmap's `report.py` prints only `[I]`, `[L]`,
   `[M]`, `[H]`, `[-]` and `[v]`. Its vulnerability lines are
   `[M] EDB-ID: <id> <title>`, which match none of those tests. The
   misconfiguration branch matches `[I]` lines that contain
   `debug`/`backup`/`config` and `200`/`found`. That is a loose text match, not
   a check.
2. **Its vulnerability data isn't installed.** Every CMSmap vulnerability lookup
   greps a local Exploit-DB checkout (`searchsploit`,
   `/usr/share/exploitdb/`). `docker/scan-tools.sh` doesn't install exploitdb,
   so the lookups return nothing, and even with it installed the data would be
   2018's.
3. **Its checkIds collapse.** The wrapper sets no `checkName` for
   vulnerabilities, so the key comes from the title,
   `[CMSmap] <cms> vulnerability detected`, which is the same for every finding.
   Every misconfiguration gets `checkName: "misconfiguration"`. A scan
   therefore yields at most one distinct checkId of each kind, and
   `findingsDiff.ts` can't tell one CMSmap finding from another (rule 8).

### Security concern

The review found a security weakness in how unmaintained CMSmap code handles
data from the scanned site. This repository is public, so the details, the
interim mitigation and the follow-up checks are recorded privately for the
owner rather than here. That weakness is the main reason this review rates
retiring CMSmap as high urgency. It applies only to the profiles CMSmap runs
in: `cms`, `offensive` and `ai-pentest`.

Other weight: the package installs CMSmap's bundled web shells
(`cmsmap/shell/{wp,joo,dru}-shell.zip`), its brute-forcer and its
post-exploitation module into the worker image, all unused. Image scanners and
AV may flag the shells. It also needs a git clone and a
`pip install --break-system-packages` into the system Python. Its plugin and
theme lists are frozen at 2018.

### Replacement coverage

| CMSmap area (in principle) | Covered today by |
|---|---|
| WordPress core, plugin and theme vulnerabilities | `wpscan` (3.8.28, WPVulnDB API, maintained), with stable `wpscan.<kind>:<slug>` checkIds. The base `wpvdb` check also covers this |
| WordPress config backups, DB exports, TimThumb | `wpscan` (`wpscan.config-backup`, `wpscan.db-export`, `wpscan.timthumb`) |
| Joomla and Drupal vulnerabilities and exposures | nuclei with `TECH_TAG_MAP` tags `joomla` and `drupal`, added when the fingerprint detects them. At v10.5.1 there are 26 Joomla and 14 Drupal template paths, plus `cve`-tagged CMS templates |
| Directory listing on CMS folders | nuclei `misconfig` templates, and the base `directory-listing` check (`bench/expectations/nginx-autoindex.json`) |

**Coverage lost by dropping it:** in practice none, because the wrapper doesn't
produce working findings today (points 1–3 above). In principle, Joomla and
Drupal plugin enumeration by wordlist. nuclei covers named vulnerable
components, not generic enumeration.

---

## 2. WhatWaf: replace with nuclei `waf-detect` plus cdncheck

### What it emits today

| checkId | Severity | When |
|---|---|---|
| `whatwaf.waf-detected` | info | a `[FIREWALL]` line or an "unidentified protection" verdict |
| `whatwaf.no-waf` | medium | only WhatWaf's final `[SUCCESS] no protection identified on target` |

`whatwaf.waf-bypass` exists in `compliance.ts`, `fixDifficulty.ts` and
`remediationText.ts` (`WAF_BYPASS`), but nothing emits it: the wrapper passes
`--skip`.

- **Profiles:** `full`, `api`, `cms`, `offensive`, `ai-pentest`. Not
  `exposure`.
- **Readers, the widest of the four:**
  - `cyberEssentialsReadiness.ts`: both checkIds decide the "boundary firewall"
    readiness line.
  - `exploitability/signals.ts`: `WAF_CHECK_ID = "whatwaf.waf-detected"` lowers
    the exploitability of other findings.
  - `estatePriority.ts`: parses the WAF name out of the
    `whatwaf.waf-detected` **title** (`[WhatWaf] WAF detected: <name>`).
  - `DashboardPanels.tsx` `WafIndicator`: reads `results.extended.whatwaf`
    (`waf`, `vendor`, `evidence`).
  - `compliance.ts`, `fixDifficulty.ts`, and `remediationText.ts`
    (`WAF_NOT_DETECTED`).
- **Tests:** `whatwaf.integration.test.ts` runs the real binary in two cases:
  an unidentified-protection verdict survives the prompt crash, and an
  unreachable target is an error. The parser was built from v1.9's source, not
  from a recorded run.

### Candidate: nuclei `http/technologies/waf-detect.yaml`

At our pinned v10.5.1 the template:

- has 95 named matchers (Cloudflare, Akamai, Imperva/Incapsula, F5 BIG-IP, AWS,
  FortiWeb, Barracuda, ModSecurity and the OWASP CRS, Sucuri, Wordfence,
  Wallarm and others), and names WhatWaf as its reference. Its signatures
  descend from WhatWaf's;
- sends **one** request (`POST /` with `_=<script>alert(1)</script>`), where
  WhatWaf sends ~24 requests over ~88 s;
- has `tags: waf,tech,misc,discovery`.

cdncheck (`exposureHelpers.ts` `edgeProvider`) separately recognises CDN and
WAF edges from IP ranges and DNS: Cloudflare, Akamai, Imperva, Sucuri and
others. It needs no HTTP request, but it can't see a WAF that runs on the
origin, such as ModSecurity or Wordfence.

### Gaps and how to close them

| Gap | Close it by |
|---|---|
| nuclei's `full` baseline (`BASELINE_TAGS`) has no `waf` or `tech` tag, so `waf-detect` doesn't run outside `exposure` | Add `waf` to `BASELINE_TAGS`. `NON_INTRUSIVE_TAGS` already includes `tech` |
| nuclei findings are `nuclei.finding:<templateId>`, and the wrapper drops the matcher name, so "which WAF" is lost | Keep `matcher-name` in `nuclei.ts`'s parse, then re-emit `waf-detect` hits as `whatwaf.waf-detected` (see the migration plan) |
| **"No WAF" needs a positive verdict (rule 7).** A nuclei run with no `waf-detect` match is an absence, not a verdict | Emit `whatwaf.no-waf` only when nuclei completed, `waf-detect` was in the executed template set, and the target answered, **and** cdncheck checked and saw no edge. Any error → no finding. This matches WhatWaf's own evidence, which is also "no signature matched", but from 1 request instead of ~24, so expect more false "no WAF" results on WAFs that only block after repeated payloads |
| WhatWaf's "behind some kind of protection" (an unidentified WAF from response changes) | Not reproduced. nuclei has only named signatures. cdncheck partly covers this for edge WAFs |
| `exposure` currently runs `waf-detect` (it carries `tech`), and that template POSTs a `<script>` probe, which arguably breaks the profile's "no test payloads" promise | Separate issue; listed under follow-ups. If `waf-detect` is excluded from `exposure`, use cdncheck alone there |

**Coverage lost:** unidentified-WAF detection from behaviour alone, and some
sensitivity on WAFs that only show themselves under repeated payloads.
**Gained:** about 1 request instead of ~24, a maintained signature set, no
Python install, no `~/.whatwaf` home-directory install hack, and no
`raw_input` crash path.

### Weight

The install is a git clone, then `requirements.txt` (`requests` and
`beautifulsoup4`, both unpinned, so at least they resolve to current versions),
then `pip install` of the clone, which runs `install_helper.sh` to rsync
plugins into `~/.whatwaf` and prompts on stdin when run as root.
`scan-tools.sh` and `SCANNER-INVENTORY.md` record the workarounds. The licence
shows as `NOASSERTION` in `scannerToolUpdates.ts`. Upstream has commits up to
2024 but no release since v1.9.

---

## 3. gospider: replace with katana, after extending katana

### What it emits today, and who depends on it

| Output | checkId / consumer | Severity |
|---|---|---|
| JS-referenced same-site endpoints (`linkfinder`) | `gospider.js-endpoints-discovered` | info |
| S3 bucket hosts (`aws`) | `gospider.aws-s3-reference` | low |
| Crawled page URLs (`url`, `robots`, `sitemap`) | **feeds `metadataLeak`** (`scanExecution.ts` ~L790): the document URLs whose metadata is checked | n/a; drives `metadataLeak.<type>:<url>` findings |
| All endpoint types | `DashboardPanels.tsx` discovery tiles (JS endpoints, URL counts) | n/a |

- **Profiles:** `full`, `osint`, `offensive`, `ai-pentest`. Not `exposure`,
  because it ignores robots.txt.
- **metadataLeak dependency:** metadataLeak takes the base crawl's document
  URLs, Photon's URLs and gospider's URLs. **Photon is not installed** (see
  `scanProfiles.ts`), so outside `exposure` **gospider is the only source of
  document URLs beyond the base crawl.** Dropping it without replacement
  reduces metadataLeak to whatever documents the base crawl links.
- **Tests:** `gospider.integration.test.ts` runs the real binary and checks
  that it finds the API paths named in a script and the S3 bucket, and that it
  drops third-party URLs. There is also a fixture from a real v1.1.6 run.

### What katana does today

katana (`katana.ts`, v1.8.0, maintained by ProjectDiscovery) runs with `-jc`,
so it already reads JavaScript for routes. **But our wrapper uses that output
only to choose up to 30 new pages for the crawler's page checks**, and those
findings are re-namespaced to `katana.*`. It:

- emits no "endpoints found in JS" inventory finding;
- has no S3 classification;
- filters `pdf`, image, `zip` and other extensions out with `-ef`, so it would
  drop exactly the documents metadataLeak needs;
- doesn't pass its discovered URLs to metadataLeak.

`katana.integration.test.ts` shows the real binary finds a JS-only page,
doesn't follow logout links, and errors on a down target.

### Gaps and how to close them

| gospider capability | katana work needed |
|---|---|
| `gospider.js-endpoints-discovered` | Keep katana's full discovered list (it is already parsed), filter it to same-site non-page paths, and emit it under the existing `gospider.js-endpoints-discovered` checkId (migration plan) |
| `gospider.aws-s3-reference` | Match S3 hosts in katana's output with `cloudMisconfig.ts`'s existing bucket regexes. The base `cloudMisconfig` check already finds buckets referenced in the **page source** and tests them for public listing; gospider's extra is buckets named only inside JS bundles |
| Document URLs for metadataLeak | Stop filtering document and image extensions out of katana's raw output (keep them out of `selectNewPages`), and pass same-site document URLs to metadataLeak alongside `crawlDocumentUrls` |
| Runs in `osint` | katana is already in `osint`, `full` and `api` |

**Coverage lost if katana is extended as above:** none expected. gospider's
`subdomains` and `form` types are parsed but feed no finding today. **If
gospider is dropped without extending katana:** both `gospider.*` checkIds and
metadataLeak's document discovery beyond the base crawl are lost.

### Weight and known issues

One 4.6 MB static Go binary, built with Go 1.16 (2021). `go.mod` pins
`golang.org/x/net v0.0.0-20210614`, whose HTML tokenizer and parser have had
denial-of-service and parsing CVEs fixed since 2021, and gospider runs them on
pages from the scanned site. Its Go 1.16 standard library (`net/http`,
`crypto/tls`) also predates years of fixes. The likely worst case is a hostile
page hanging or crashing the crawl (we already bound it with a 180 s timeout),
not code execution. Confirm with `govulncheck`.

---

## 4. kiterunner: replace with ffuf

### What it emits today

| checkId | Severity |
|---|---|
| `kiterunner.hidden-api-endpoint` (one roll-up finding with up to 5 examples) | medium |

- **Profiles:** `full`, `api`, `offensive`, `ai-pentest`.
- **Readers:** `compliance.ts`, `fixDifficulty.ts`, and `remediationText.ts`
  (`KITERUNNER_HIDDEN_ENDPOINT`). `threatWatch/safeChecks.test.ts` lists it as
  "not a version read". Nothing else reads its output: it doesn't feed
  `apiSpecInjection`, `arjun` or anything else.
- **Tests:** `kiterunner.integration.test.ts` runs the real binary, and there
  is a fixture from a real v1.0.2 run.

### Why ffuf is a like-for-like swap here

kiterunner's selling point is the Assetnote Swagger-derived dataset: each
route with its method, headers and body. **We don't use it.** The wordlist is
our own flat `src/worker/tools/wordlists/api-routes.txt` (126 path stems),
compiled with `kr kb convert`. That is why the wrapper needs
`--kitebuilder-full-scan`, and the recorded fixture shows `GET` only. What we
run is therefore a GET wordlist probe of 126 paths with wildcard detection,
which is what ffuf does with a catch-all filter. `contentDiscovery.ts`
already has one (`calibrateCatchAll` plus `-fs`), and ffuf's `-ac` or rule
11's `fetchBaseline` are alternatives.

ffuf 2.3.0 is already pinned and SHA-verified, maintained, and has a real-run
parser (`contentDiscovery.ts`, `fixtures/ffuf/`,
`contentDiscovery.integration.test.ts`).

### The one design question: profile placement

`contentDiscovery` (ffuf) is **offensive-only**, because a path brute-force
counts as attack traffic. kiterunner, which is also a path brute-force, sits in
`full`. That inconsistency predates this review. A replacement has to choose:

- **(a) recommended:** add an `apiRoutes` mode to the ffuf wrapper (API
  wordlist, its own rate cap, no `content-dirs.txt`). It runs wherever
  kiterunner runs today (`full`, `api`) under the `kiterunner.*` checkId, so
  scheduled-scan behaviour doesn't change;
- **(b):** fold API routes into `contentDiscovery`. That would move the check
  into the offensive profile only, removing `hidden-api-endpoint` from `full`
  and `api` scans, so it is a product decision.

The other candidate, katana JS extraction plus `apiSpecInjection`, finds routes
the site's code **references** and tests spec-documented parameters. It
complements a wordlist probe but doesn't replace it: kiterunner's value is
routes that are *not* referenced anywhere.

**Coverage lost with (a):** none. Same list, same method, and wildcard handling
is at least as good (`calibrateCatchAll`, or rule 11's `fetchBaseline`).

### Weight and known issues

One 5.8 MB static Go binary, built with Go 1.15 (2021). It uses
`valyala/fasthttp v1.20.0` as its HTTP client against the target, and the
2021-era `golang.org/x/crypto` and `golang.org/x/sys`. The repo has commits up
to 2026-07 but no release since v1.0.2. It is AGPL-3.0, run unmodified as a
separate program; ffuf is MIT, which simplifies `THIRD-PARTY-NOTICES.md`. The
install also has a separate soft step that compiles the `.kite` wordlist and
sets `KITERUNNER_WORDLIST`.

---

## Coverage-gap table

What would be lost if each tool were removed **today, with no other change**,
and what closes each gap.

| Tool → candidate | checkId(s) at risk | Other consumers at risk | Lost with no work | Closed by | Residual gap after the work |
|---|---|---|---|---|---|
| CMSmap → wpscan + nuclei CMS tags | `cmsmap.vulnerability:*`, `cmsmap.misconfiguration:*` | CMS dashboard panel, attackMap, compliance | Nothing that works today (the parser never matches CMSmap's output, and exploitdb is absent) | Nothing needed | Wordlist enumeration of Joomla and Drupal plugins with no named vulnerability |
| WhatWaf → nuclei `waf-detect` + cdncheck | `whatwaf.waf-detected`, `whatwaf.no-waf` | CE readiness, exploitability signal, estate priority (WAF name from the title), `WafIndicator` | Every WAF signal in `full`, `api` and `cms` | `waf` tag in `BASELINE_TAGS`; keep `matcher-name`; re-emit under the `whatwaf.*` ids with a compatible title; strict `no-waf` gate | WhatWaf's behavioural "unidentified protection"; lower sensitivity (1 request instead of ~24) |
| gospider → katana | `gospider.js-endpoints-discovered`, `gospider.aws-s3-reference` | **metadataLeak document discovery** (Photon not installed); dashboard discovery tiles | JS endpoint inventory, S3 references in JS, metadataLeak beyond the base crawl | Expose katana's discovered URLs; S3 regex; stop dropping document extensions; feed metadataLeak | None expected |
| kiterunner → ffuf (`apiRoutes` mode) | `kiterunner.hidden-api-endpoint` | none | Hidden API route probing in `full` and `api` | ffuf mode with `api-routes.txt` and catch-all filtering, same profiles | None, as long as option (a) keeps the same profiles |

---

## Migration plan

### The constraint: checkIds and lifecycle coverage

Two pieces of code decide what happens to existing findings:

- `findingsDiff.ts` matches findings across scans **by checkId** (CLAUDE.md
  rule 8). A replacement that emits a new checkId turns every open finding into
  "fixed" plus a "new" one, which churns tickets and SLA clocks.
- `findingLifecycle.ts` marks a finding fixed only if the scan **could** have
  seen it. `findingSource()` maps the checkId prefix to a key of
  `results.extended`. **If the prefix matches no key, as after a tool is
  removed, the source falls back to `"extended"`, and the finding counts as
  covered whenever *any* extended tool completed.** Simply deleting a wrapper
  would therefore mark every open `whatwaf.*`, `gospider.*`, `kiterunner.*` and
  `cmsmap.*` finding fixed on the next scheduled scan and close its tickets,
  which is the false "fixed" that rule 7 exists to prevent.

### Rules for every swap

1. **Keep the old checkId** when the replacement detects the same thing:
   `whatwaf.waf-detected`, `whatwaf.no-waf`, `gospider.js-endpoints-discovered`,
   `gospider.aws-s3-reference` and `kiterunner.hidden-api-endpoint` survive
   unchanged. The finding's *title* can drop the old tool name, but
   `estatePriority.ts` parses the WAF name from the title, so either keep the
   `WAF detected: <name>` suffix or move estatePriority to a structured field
   in the same PR.
2. **Point the old prefix at the producing tool** by adding a `TOOL_ALIASES`
   entry in `findingLifecycle.ts` (for example `whatwaf → nuclei`,
   `gospider → katana`, `kiterunner → <ffuf key>`), so a finding is resolved
   only by a scan in which its real producer completed. Alternatively, keep
   the old `results.extended.<tool>` key, produced by the new code, which also
   keeps `WafIndicator` and the dashboard tiles working unchanged. The second
   option touches fewer readers and is preferred for WhatWaf.
3. **Keep the prefix in `EXTENDED_TOOL_PREFIXES`** (`extendedToolCheckIds.ts`)
   after the tool goes, with a "retired" comment, as was done for `xsser`, so
   the on-demand retest button stays hidden for old findings.
4. **Leave the `compliance.ts`, `fixDifficulty.ts` and `remediationText.ts`
   entries** for retained checkIds, and update the remediation wording only
   where it names the old tool.
5. **Prove the swap with a real binary.** Each replacement path needs a
   `*.integration.test.ts` case for what the old tool's test proved: S3 and JS
   endpoints for gospider, the API routes for kiterunner, and a WAF signature
   for WhatWaf. For a path-probing check, add a bench fixture and expectation
   (rule 14).

### For a tool dropped with no successor (CMSmap)

Its findings must neither be falsely "fixed" by an unrelated tool's run nor
stay open forever. The cleanest way:

1. Remove `cmsmap` from `SCAN_PROFILES`, `EXTENDED_TOOL_NAMES`,
   `scanExecution.ts`, `DashboardPanels.tsx` and the `scan-tools.sh` install,
   following the xsser retirement (E-72b) as precedent.
2. Keep `cmsmap` in `EXTENDED_TOOL_PREFIXES`.
3. In the same PR, close open `cmsmap.*` lifecycle rows **explicitly** as
   "check retired", not as "fixed", with one scripted update or migration and
   an audit entry. Don't let the generic `"extended"` fallback resolve them.
   Today's wrapper produces few or no real findings, so few rows are expected;
   check the count first.

### Order of work

Each step is a separate PR. Steps 1–4 are independent.

0. **Verify (no code):** run `govulncheck -mode=binary` on the gospider and
   kiterunner binaries from the image, and count open `cmsmap.*` and
   `whatwaf.*` lifecycle rows.
1. **CMSmap first:** apply the interim mitigation from the private note, then
   retire the tool as described above.
2. **kiterunner → ffuf `apiRoutes` mode,** keeping `kiterunner.hidden-api-endpoint`.
   This is the smallest swap and has no downstream readers.
3. **gospider → katana:** first extend katana (expose discovered URLs, S3
   matching, document URLs into metadataLeak) and run it **alongside** gospider
   for a few scheduled cycles, comparing the counts of the two checkIds and the
   metadataLeak inputs per site. Then switch the `gospider.*` emission to
   katana and remove gospider.
4. **WhatWaf → nuclei + cdncheck:** add `waf` to `BASELINE_TAGS`, keep
   `matcher-name`, and build the `results.extended.whatwaf` shape from nuclei
   plus cdncheck. Run in shadow mode next to WhatWaf for a few cycles and
   compare verdicts per site before switching. Watch `whatwaf.no-waf` rates,
   because a rise means the single-request template is missing WAFs that
   WhatWaf found.
5. **Docs:** update `SCANNER-INVENTORY.md`, `FUNCTIONALITY-MATRIX.md`,
   `THIRD-PARTY-NOTICES.md` (dropping the AGPL kiterunner and the GPL
   WhatWaf/CMSmap), and the MonitoredTargets "WPScan/CMSmap" hint.

## Follow-ups this review found (not in scope)

- `exposure` runs nuclei's `waf-detect` (tag `tech`), which POSTs
  `<script>alert(1)</script>`. That arguably breaks the profile's "no test
  payloads" promise. Consider adding `-exclude-id waf-detect` under
  `nonIntrusive`, or accepting it explicitly in `SCANNER-INVENTORY.md`.
- The `whatwaf.waf-bypass` checkId has compliance, difficulty and remediation
  entries but no producer.
- kiterunner, a path brute-force, sits in `full`, while ffuf's
  `contentDiscovery` is offensive-only. The owner should decide on one policy
  for wordlist probing.
