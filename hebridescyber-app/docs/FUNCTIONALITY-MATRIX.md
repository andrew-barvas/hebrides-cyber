# Functionality matrix

The single source of truth for **what exists, how it's triggered, and how
it's actually gated** — as opposed to how it's described on the pricing page
or in marketing copy. Built by reading the code, not the docs; where this
disagrees with another doc, this file is right and the other one needs
fixing (file an issue/PR against it, or check `docs/ROADMAP.md` — a known
mismatch may already be tracked there as an `E-nn`).

This file owns *what exists and how it's gated*. It does not own *what a
feature is for or how a customer uses it* (`docs/USER-GUIDE.md`), or *how
the code implements it* (`CLAUDE.md`). Link to a row here rather than
re-describing it elsewhere.

**Two-root repo layout**, relevant to the "code path" columns below: the app
lives in `hebridescyber-app/`; `marketing/`, `action/`, and the primary
`.github/workflows/` (including `deploy.yml` and `scheduled-scans.yml`) live
one level up, at the git root. Paths below are relative to
`hebridescyber-app/` unless prefixed `../`.

**Enforcement column legend:**
- ✅ **server** — enforced in an API route or RLS policy; a client can't bypass it
- ⚠️ **client-only** — a UI element is hidden/shown by plan, but the underlying API has no check
- ❌ **none** — no plan check exists at any layer; available to any authenticated account regardless of tier
- 🔒 **service-role-only** — not plan-gated because it's not customer-writable at all (admin/service paths)

*As of 2026-10-12.*

---

## 1. Pricing tiers (context for every gate below)

| Tier | Price | Advertised (`src/app/pricing/page.tsx`) |
|---|---|---|
| Free | £0 | 1 scan, ever |
| Free trial of Pro | £0 for 14 days | Off unless `TRIALS_ENABLED=true`. Daily scans of one proved website, no card; one per account, and one a year per website even if the account is deleted |
| Basic | £20/mo | "Weekly automated scans, monthly Security Score email, critical alerts" |
| Pro | £35/mo | "Daily automated scans, plus everything in Basic — dependency monitoring, Slack alerts" (marked "Most popular") |
| Agency | £75/mo | "Daily automated scans across multi-site monitoring, white-label PDF reports, priority support" |
| One-off audits | £300 / £800 / £1,800 | Small Website / Standard Web App / Full SaaS — manual, routes to `/contact`, no self-serve path |

---

## 2. Base passive scanner suite

Runs via `runAllChecks()` (`src/lib/scanners/index.ts`) on **every** scan
regardless of plan, including the one free scan. Extraction/normalisation
rules for all of these live in `docs/SCANNER-CONVENTIONS.md`.

| Module | What it checks | External credential | Unconfigured behaviour | Plan gate | Tests |
|---|---|---|---|---|---|
| `tls.ts` | Protocol/cipher strength, cert expiry/age, self-signed, SANs, HSTS | none | n/a | none — every scan | ✅ `tls.test.ts` |
| `headers.ts` | OWASP Secure Headers, CSP parsing, cookie flags, CORS wildcard, info disclosure | none | n/a | none | ✅ `headers.test.ts` |
| `dns.ts` | SPF, DKIM, DMARC, MTA-STS, TLS-RPT, CAA, DNSSEC signal, IPv6, MX | none | n/a | none | ✅ `dns.test.ts` |
| `exposure.ts` | Sensitive paths (`.git/HEAD`, `.env`, backups, debug pages), `security.txt` | none | n/a | none | partial |
| `directoryListing.ts` | Autoindex on ~20 common paths | none | n/a | none | no |
| `cloudMisconfig.ts` | Public S3/Azure Blob/GCS buckets referenced by the target's own page | none | n/a | none | no |
| `fingerprint.ts` | Passive tech detection (40+), risky-software flags | none | n/a | none | no |
| `ports.ts` | ~30 security-relevant TCP ports, pure `node:net` | none | n/a | none | no |
| `playwright.ts` | Load errors, mixed content, console errors, redirect chain | Chromium binary | `status: "error"` if not installed | none | no |
| `recon.ts` | Shodan InternetDB (CVEs/ports/tags), crt.sh subdomains | none (free/keyless) | n/a | none | no |
| `webapp.ts` | robots.txt, dangerous methods, error disclosure, WP/Joomla/Drupal/Magento/Shopify deep scan, CORS reflected-origin, vulnerable JS libs, missing SRI | none | n/a | none | no |
| `osv.ts` | CVE enrichment for JS libs via OSV.dev | none (free/keyless) | n/a | none | no |
| `safeBrowsing.ts` | Google Safe Browsing (malware/phishing) | `GOOGLE_SAFE_BROWSING_API_KEY` | `not_configured`, no findings | none | no |
| `waybackDiscovery.ts` | Historical still-live endpoints via CDX | none (free/keyless) | n/a | none | no |
| `hibp.ts` | HaveIBeenPwned domain breach search | `HIBP_API_KEY` (paid) | `not_configured`; even with a key, most domains show `not_verified` (HIBP's own separate verification) | none | no |
| `wpvdb.ts` | WordPress plugin CVE matching via WPScan VDB | `WPSCAN_API_TOKEN` (free 25 req/day) | `not_configured`; the plain "plugin detected" finding still fires | none | no |
| `takeover.ts` | Dangling DNS / subdomain takeover: CNAMEs from the site and its CT-log subdomains (≤60) to 15 provider patterns (Azure ×5, Elastic Beanstalk, S3, GitHub Pages, Bitbucket, Pantheon, Surge, Heroku, Shopify, Fastly, Tumblr), reported only with NXDOMAIN or the provider's own unclaimed page | none | n/a; `not_applicable` for a bare IP | none | ✅ `takeover.test.ts` |
| `domainRegistration.ts` | Registered-domain expiry (≤30 days / expired) and gTLD transfer lock, from the registry's RDAP record | none (IANA bootstrap + registry RDAP, keyless) | `not_applicable` when the TLD has no RDAP or the registry has no record; `error` if unreachable — never a finding | none | ✅ `domainRegistration.test.ts` |
| `subdomainCerts.ts` | Certificate expiry (expired / within 21 days) on up to 20 CT-log subdomains, most recently certified first; one finding per certificate; the site's own cert skipped | none | `not_applicable` with no other hostnames; `error` when crt.sh failed or no host answered on 443 — never "all fine" | none | ✅ `subdomainCerts.test.ts` |
| `endOfLife.ts` | End-of-life software: PHP/nginx/Apache (headers), Drupal/Joomla (webapp probes), Angular/jQuery/Bootstrap, against endoflife.date release-line dates; heads-up 90 days out; distro-packaged versions downgraded to "confirm with vendor". WordPress/IIS/Ghost deliberately excluded | none (endoflife.date, keyless) | `not_applicable` when nothing versioned is detected; `error` if any lookup fails — never "nothing is EOL" | none | ✅ `endOfLife.test.ts` |
| `siteHealth.ts` | Site health, from the page visit the scan already makes and one more as a phone on a slow connection: speed (server answer, first and largest paint and where that wait went, load, files, size, layout shift, blocking time), six things that slow a page (files that hold it up, no compression, heavy, oversized and early-loaded images, short caching), a timeline of the first 60 files, missing files, broken links between the site's own pages (from the crawl), eight basics search engines and shared links read, up to 20 outside addresses by size, and axe-core's WCAG 2.x A/AA rules (at most 60 problems, 3 examples each). Never a finding, never in the score. Section and speed trend on the owner's scan page; an alert after two slow scans in a row (`slowSiteAlerts.ts`, switch `slow_site`) | none (Chromium) | each part is null ("couldn't check") on its own; absent when the page answered with an error; paint times left out if the browser couldn't be warmed up | none | ✅ `siteHealth.test.ts` (both; one runs a real browser), `slowSiteAlerts.test.ts`, `SiteHealthSection.test.tsx`, `site-health-auth.spec.ts` |
| `scriptInventory.ts` | Third-party script inventory (PCI DSS 6.4.3 / 11.6.1): external script origins from the HTML and the headless browser's runtime capture, ≤50 origins, ≤5 sample URLs each, integrity all/some/none/unknown; one `script-inventory.unreviewed:<origin>` finding per origin (medium on pages with payment signals) until accepted with a justification; report table on the owner's scan page | none (Chromium for runtime capture) | `partial` (HTML only, can't resolve findings) when the browser fails; `error` when neither source loads — never an empty list | none | ✅ `scriptInventory.test.ts`, `playwright.test.ts`, `ScanReportView.scriptInventory.test.tsx` |
| `crawler.ts` + `crawlFindings.ts` | Site crawler (E-70): breadth-first, same site only (www/apex one site), read-only GETs, ≤50 pages / depth 3 / 4 concurrent / 45 s, honours robots.txt (`*` group), seeds from links, sitemap.xml and live Wayback URLs; never follows logout/delete/cart-action links, never submits forms; per-page headers, cookie flags, mixed content, SRI, forms over HTTP, error disclosure on 404/5xx pages, third-party scripts merged into the script inventory. Findings: `crawl.header-gap:<header>` (sent by the home page, missing on inner pages — one finding listing pages), `crawl.cookie-flags:<name>`, `crawl.missing-sri`, and `crawl.mixed-content:<path>` / `crawl.insecure-form:<path>` / `crawl.error-disclosure:<path>` (≤10 pages each). Start page is left to the existing checks so nothing is scored twice | none | `error` if the start page is unreachable or returns ≥400 (e.g. a firewall); `partial` on page cap, time budget, 429/503, many failed requests or unreadable robots.txt — `findingLifecycle.ts` never resolves crawl findings on those | none | ✅ `crawler.test.ts` |
| `threatIntel.ts` (final pass) | CISA KEV membership (+ ransomware use) and FIRST EPSS for every CVE-backed finding; report badges and within-severity ordering, `threat_intel` in the API, CSV columns | none (both free/keyless) | fields omitted — never shown as "not exploited" | none | ✅ `threatIntel.test.ts` |
| `compliance.ts` | Maps `checkId` → Cyber Essentials / OWASP Top 10 / CIS Controls v8 | none | n/a (deliberately non-exhaustive) | none | ✅ `compliance.test.ts` |
| `remediationText.ts` | Static fix prose attached per finding | none | n/a | none | ✅ `remediationText.test.ts` |

Scoring: `scoreFromFindings()` — 100 minus each finding's `findingPenalty()`
(`scanners/riskScore.ts`), floored at 0. The base is `{critical:30, high:15,
medium:7, low:2, info:0}`; a CVE-backed finding is raised to at least its CVSS
band's penalty, multiplied 1.5x if in CISA KEV (2x if used in ransomware) or 1.4x/1.2x for
EPSS ≥ 0.5/≥ 0.1, reduced 0.75x for a measured EPSS < 0.01 when not in KEV, and
capped at 45 per finding. A finding with no CVSS or threat intel costs exactly
its flat penalty. Summary: Azure OpenAI if configured, else a
deterministic templated fallback (no plan gate either way).

---

## 3. Extended active-tool suite

**Stale as of 2026-09-14 — corrected 2026-10-12.** Gating moved to named
scan profiles (`src/lib/scanProfiles.ts`'s `ScanProfile`/`resolveToolConfig()`),
resolved per job by `decideScanConfig()` in `run-queued-scan-jobs.ts`: an
on-demand job (`job.scan_id` preset, from the dashboard or `POST /api/v1/scans`)
always resolves to `"safe"` (none of this suite); a scheduled job resolves its
profile from the target/bundle, defaulting to `"full"`. `"full"` runs every tool
below except the Tier A offensive-only ones (`contentDiscovery`, `credentialSpray`,
`strix`, `cairn`) — those run only under the `"offensive"` profile, itself gated
on the Tier A plan **and** a current per-target authorization **and** a verified
domain (`run-queued-scan-jobs.ts`; see `docs/USER-GUIDE.md` §6).

| Module | What it checks | Requirement | Unconfigured behaviour | Gate | Tests |
|---|---|---|---|---|---|
| `src/worker/tools/nmap.ts` | `-sV` TCP connect + service detection on 13 fixed dangerous ports (21,22,23,25,3306,5432,6379,27017,9200,2375,2376,8500,2379); only 6 of them can produce a `nmap.dangerous-port` finding | `nmap` binary | `not_configured` on ENOENT | ⚠️ path-gated, not plan-gated | no |
| `src/worker/tools/nuclei.ts` | Templates scoped to detected tech + baseline tags | `nuclei` binary | `not_configured` | ⚠️ path-gated | no |
| `src/worker/tools/zap.ts` | Full spider + active scan | `ZAP_API_URL` + `ZAP_API_KEY` (E-14 fixed: no default, returns `not_configured` if either is unset) | `not_configured` | ⚠️ path-gated | no |
| `src/worker/tools/sqlmap.ts` | SQL injection confirmation. Not in the default `full` profile since 2026-10-30; runs in `api` and the offensive modes | `sqlmap` binary | `not_configured` | ⚠️ path-gated | no |
| `src/worker/tools/commix.ts` | OS command injection confirmation. Not in the default `full` profile since 2026-10-30; runs in `api` and the offensive modes | `commix` binary. **Verified only against a captured negative run** (`tool-integration.yml`); xsser was retired (not installable on the runner image, ZAP covers XSS) | `not_configured` | ⚠️ path-gated | no |
| `src/worker/tools/dalfox.ts` | XSS depth: confirmed (DOM-verified) reflected-XSS parameters. Not in the default `full` profile since 2026-10-30; runs in `api` and the offensive modes | `dalfox` binary, pinned v3.2.4 + SHA-256. **Verified against a real positive and negative run** (`tool-integration.yml`); Dalfox exits 1 on a finding, not 0 — the wrapper always reads the output file regardless | `not_configured` | ⚠️ path-gated | yes — `dalfoxOutput.test.ts` on real captured fixtures, `dalfox.test.ts`, `dalfox.integration.test.ts` (real binary) |
| `src/lib/scanners/subdomains.ts` | Subfinder passive enumeration, takeover candidates | `subfinder` binary | `not_configured` | ⚠️ path-gated | no |
| `src/lib/scanners/deepTls.ts` | testssl.sh: protocol/cipher/FS/named-CVE suite | `TESTSSL_PATH` or on PATH | `not_configured` | ⚠️ path-gated | no |
| `src/lib/scanners/secretScan.ts` | Gitleaks over a connected repo | connected repo + GitHub access + `git` | `not_configured`/`not_applicable` | 🔒 requires repo connection (ungated by plan) | no |
| `src/lib/scanners/dependencyManifest.ts` (+ `dependencyLockfiles.ts`) | Lockfiles (npm/pnpm/Yarn, Poetry/Pipfile, Composer, go.sum, Gradle, Bundler, Cargo, NuGet) → every package incl. transitive, exact versions → OSV.dev querybatch + advisory details; manifest-range fallback (npm/pip/Composer/Go/Maven); full inventory → CycloneDX SBOM (E-67) | connected repo + GitHub access | `not_configured`/`not_applicable`; `error` when OSV.dev or GitHub can't be read | 🔒 requires repo connection (ungated by plan) | yes — every lockfile parser on fixtures (`dependencyLockfiles.test.ts`), scan flow with stubbed GitHub/OSV incl. fallback and error paths (`dependencyManifest.test.ts`), unclaimed private package names with stubbed registries (`unclaimedPackage.test.ts`), querybatch/pagination/ECOSYSTEM fix versions (`osv.test.ts`), SBOM (`sbomExport.test.ts`, `src/__tests__/api/v1/scans/[id]/sbom.test.ts`), legacy manifest parsers (`src/__tests__/scanners/dependencyManifest.test.ts`). Not yet run against live OSV.dev from this branch |
| `src/lib/scanners/dockerBaseImage.ts` | Dockerfile base-image EOL via endoflife.date | connected repo + GitHub access | `not_configured`/`not_applicable` | 🔒 requires repo connection (ungated by plan) | no |
| `src/lib/scanners/authenticatedCheck.ts` + `authenticatedCrawl.ts` | Header/cookie/CSP recheck on the start page, **plus a real signed-in crawl** (header/cookie/mixed-content/SRI across every reachable page while logged in, `crawl.auth.*` checkIds, namespaced so they never merge with anonymous findings) | saved credential on a monitored target | `not_applicable` | ✅ **server** — `account/target-auth.ts` is `planGate(…, "agency")`-gated on write (see §4); this row's old "no plan check" claim was stale | no |
| `src/lib/scanners/apiSignedIn.ts` | Reads the site's documented API endpoints with the saved sign-in (GET only): sensitive or undocumented fields, private answers shared caches may keep | saved sign-in and an API description | `not_applicable` / `not_configured` | ✅ **server**: same Agency gate on saving the sign-in | no |
| `src/worker/tools/wpscan.ts` | WPScan WordPress enumeration | `wpscan` binary + `WPSCAN_API_TOKEN` | `not_configured` | ⚠️ path-gated | no |
| `src/worker/tools/cmsmap.ts` | CMSmap CMS fingerprint/scan | `cmsmap` binary | `not_configured` | ⚠️ path-gated | no |
| `src/worker/tools/gospider.ts` | Web spidering/link extraction | `gospider` binary | `not_configured` | ⚠️ path-gated | no |
| `src/worker/tools/photon.ts` | Data extraction/OSINT | `photon` binary | `not_configured` | ⚠️ path-gated | no |
| `src/worker/tools/metadataLeak.ts` | Document metadata OSINT | none (HTTP-based) | n/a | ⚠️ path-gated | no |
| `src/worker/tools/zapAjaxSpider.ts` | ZAP AJAX spider for JS-heavy SPAs | `ZAP_API_URL` | `not_configured` | ⚠️ path-gated | yes (unit + integration) |
| `src/lib/scanners/hostProbe.ts` | httpx: live-host probing of the target + discovered subdomains (status/title/tech/TLS) | `httpx` binary | `not_configured` | ⚠️ path-gated | yes (fixture + integration) |
| `src/worker/tools/contentDiscovery.ts` | **Tier A offensive only.** ffuf bounded directory/path discovery | `ffuf` binary + curated wordlist | `not_configured` | 🔒 Tier A + per-target authorization + verified domain (see intro above) | yes (fixture + integration) |
| `src/worker/tools/credentialSpray.ts` | **Tier A offensive only.** hydra login credential spraying against ONE owner-designated test account | `hydra` binary + `CREDENTIAL_SPRAY_LOGIN`/`_WORDLIST`/`_FORM` | `not_configured` | 🔒 Tier A + per-target authorization + verified domain | parser only — UNVERIFIED end-to-end, no real credential target in CI |
| `src/worker/tools/strix.ts`, `cairn.ts` | **Tier A offensive only.** Autonomous AI exploit agents | LLM API key + Docker | `not_configured` | 🔒 Tier A + per-target authorization + verified domain | no — UNVERIFIED, real-CLI wrapper rewrite still pending (see NEXT-STEPS) |
| `src/worker/tools/whatwaf.ts` | WAF/IDS detection | `whatwaf` binary | `not_configured` | ⚠️ path-gated | no |
| `src/worker/tools/kiterunner.ts` | API endpoint brute-force discovery | `kiterunner` binary | `not_configured` | ⚠️ path-gated | no |
| `src/worker/tools/arjun.ts` | Hidden parameter discovery | `arjun` binary | `not_configured` | ⚠️ path-gated | no |
| `src/worker/tools/sessionCheck.ts` | Session management analysis | none (HTTP-based) | n/a | ⚠️ path-gated | no |
| `src/worker/tools/jwtAnalysis.ts` | JWT security analysis: decodes observed tokens only, never forges/replays one | none (HTTP-based) | n/a | ⚠️ path-gated | yes (real-token fixtures, all status paths) |
| `src/worker/tools/badsecrets.ts` | Known framework secret keys (badsecrets, passive mode, AGPL run unmodified as a separate program) | `badsecrets` binary (own virtualenv) | `not_configured` | ⚠️ path-gated (full, api, cms) | yes (unit: all status paths, key never stored; real-binary integration test in `tool-integration.yml`) |
| `src/worker/tools/katana.ts` | JS-aware page discovery (katana), then the crawler's page checks on pages the base crawl missed (`katana.*`) | `katana` binary | `not_configured` | ⚠️ path-gated (full, api, osint) | yes (unit: all status paths, lifecycle coverage; real-binary integration test in `tool-integration.yml`) |
| `src/lib/scanners/trivyScan.ts` | Base-image CVEs + IaC misconfig | connected repo + `trivy` binary | `not_configured`/`not_applicable` | 🔒 requires repo connection | yes (parsers) |
| `src/worker/tools/sast.ts` | Static code analysis (Opengrep engine, own rule pack in `sast-rules/`, JS/TS + Python + PHP) | connected repo + `opengrep` binary + `sast-rules/` | `not_configured`/`not_applicable` | 🔒 requires repo connection (full + osint profiles) | yes (parser on captured output, all status paths; rule tests in `sast-rules.yml`) |
| `src/worker/tools/workflowSecurity.ts` | GitHub Actions workflow security (zizmor, a real third-party tool — 40 real audit idents) | connected repo + `zizmor` binary (PyPI) | `not_configured`/`not_applicable` | 🔒 requires repo connection (full + osint profiles) | yes (parser on captured real-binary output, all status paths; catalogue tested against the real audit list) |

`DANGEROUS_TOOL_PORTS` in `scanExecution.ts` escalates nmap hits on
2375/2376/6379/9200/27017/2379 to critical unconditionally.

---

## 4. API routes

Auth models: **session** (`authenticateApiRequest()`, `caller.via === "session"`
required) · **key-or-session** (either credential) · **admin**
(`requireAdmin()`) · **service-token** (`X-Service-Token`) · **public**.

### Scanning

| Route | Methods | Auth | Trigger | Plan gate | Enforcement |
|---|---|---|---|---|---|
| `run-scan.ts` | POST | session only | on-demand, two-step | free-tier cap (1 scan ever); 10/hr rate limit | ✅ server (`isFreeTierExhausted`, `checkRateLimit`) |
| `verify-ownership.ts` | POST | session only | manual | none | ✅ server — 10/hr rate limit (E-12, fixed); no plan gate |
| `account/terms.ts` | GET, POST | session only | dashboard | none | ✅ server: records the terms version in force, refuses any other (409) |
| `clients/index.ts`, `clients/[id].ts` | GET, POST, PATCH, DELETE | session only; a team's admins and developers with `?account=`, except DELETE | `/dashboard/clients` | Agency; GET (names and sites only) and DELETE on any plan | ✅ server: `planGate`, `accountRole`, and every read and write names one account |
| `clients/sites.ts` | GET, PUT | session only, own account | `/dashboard/assets` | Agency | ✅ server: `planGate`, and every read and write names the caller's own account |
| `clients/[id]/logo.ts` | GET, PUT, DELETE | session only; a team's admins and developers with `?account=` | `/dashboard/clients` | Agency | ✅ server: `planGate`, `accountRole`, and every read and write names one account; a file outside the account's own folder is never read or deleted |
| `clients/[id]/handover.ts` | GET, POST | session only, own account | `/dashboard/clients` | Agency | ✅ server: `planGate`, and every read and write names the caller's own account; a site added since the owner agreed stops nothing |
| `clients/[id]/report.ts` | PUT, DELETE | session only | `/dashboard/clients` | Agency; DELETE on any plan | ✅ server: `planGate`, checked again by the sender |
| `account/usage.ts` | GET | session only | Account page load | none: information only, it limits nothing | ✅ server: the caller's own account, takes no ID |
| `account/trial.ts` | GET, POST | session only | manual | none: for accounts that have never had a plan. 404 unless `TRIALS_ENABLED=true` | ✅ server: the caller's own account and proved sites only; one an account and one a website in the database; 10/hr rate limit |
| `account/export.ts` | GET | session only | manual | none | ✅ server: the caller's own account only, 3/hr rate limit |
| `generate-report.ts` | GET | key-or-session | manual | branding applied only on `plan === "agency"`; 10/hr rate limit (E-12) | ✅ server for branding and rate limit |
| `generate-fix-pr.ts` | POST | session only | manual, **no UI caller exists** | Pro/Agency | ✅ server — `planGate(…, "pro")` at PR time (a repo connection outlives a downgrade), then 10/hr rate limit (E-12) |
| `scans/[id]/ai-fix.ts` | POST | key-or-session | manual, per-finding | none | ✅ server — 10/hr rate limit (E-12, fixed); no plan gate, Azure OpenAI spend still uncapped per-request within that limit |
| `scans/[id]/create-ticket.ts` | POST | key-or-session | manual, per-finding | none | ✅ server — 10/hr rate limit (E-12, fixed); no plan gate |
| `scans/[id]/retest-finding.ts` | POST, GET | key-or-session | manual, per-finding | POST: none for base findings, any active plan for deep checks | ✅ server — 10/hr. A deep-check finding runs only the tool that found it (10/day, `src/lib/findingRecheck.ts`, migration 120), or the site's own scheduled scan where one tool can't answer alone (3/day); both inside its scan window, never the offensive profiles. GET `?checkId=` on the new scan answers `running`, `failed`, `still_present`, `fixed` or `not_checked` (`src/lib/findingRetest.ts`) (E-30) |
| `scans/[id]/shares.ts` | GET/POST/DELETE | session only | manual | max 10/scan, max 365-day expiry (hardcoded, not plan-varied) | ✅ server (caps), ❌ not plan-differentiated |
| `scans/[id]/replay.ts` | POST | key-or-session | manual | none | ✅ server — 10/hr rate limit; resolves scan profile from `monitored_targets`, defaults to `safe` |

### Account / settings

| Route | Auth | Plan gate | Enforcement |
|---|---|---|---|
| `keys.ts` | session only | max 20 keys | ❌ no plan gate — not advertised as tier-specific anywhere; not gated by this pass, needs an explicit product decision if that's meant to change (`docs/ENHANCEMENTS.md` E-02) |
| `webhooks.ts` | session only | max 20 | ✅ **intentional, not a gap** — `docs/USER-GUIDE.md` §3.5 explicitly documents outbound webhooks as "for anyone building their own integration," unlike Slack/Teams alerts (Pro/Agency) on the same page |
| `account/connect-repo.ts` | session only | Pro/Agency (POST only) | ✅ **server** — `planGate(…, "pro")` (active subscription only, admins exempt); DELETE stays available regardless of plan. Since #248 POST requires `targetUrl`, one of the owner's monitored sites, stored as `repo_connections.target_host`; only that site's scans use the repository |
| `account/offensive-authorization.ts` | session only | Tier A (POST only) | ✅ **server** — `planGate(…, "tier_a")`; `expiresAt` required, future and at most 30 days away (#280, `authorizationExpiryProblem`); target must be a monitored site; 409 without an `engagementId` on a host an open or stopped engagement names. DELETE (revoke) on any plan. The worker gate in `run-queued-scan-jobs.ts` stays authoritative |
| `account/activity.ts`, `account/audit-export.ts` | session only | — | n/a — the account's own activity log, for its owner and its team's admins and auditors |
| `account/push.ts` | session only | any paid plan to turn a device on; max 10 | ✅ server: `planGate(…, "basic")`; 503 without our keys. Lists, tests and turns off the caller's own devices only (migration 175). Used by `/dashboard/alerts` |
| `notices.ts` | session only | — | n/a — lists and marks as read the caller's own notices (migration 188), only for accounts they can still see |
| `account/sign-in-check.ts` | session only | 60 an hour | n/a — says which browser the caller's own sign-in is in, and emails its owner when it is a new one (migration 206). Never says which it was. A sign-in that skips it is found by the hourly sweep in `enqueue-scheduled-scans.ts` |
| `account/sessions.ts` | session only | — | n/a — lists and ends the caller's own sign-ins (migration 146). A sign-in stops after 30 days (migration 156) |
| `account/two-factor.ts` | session only | — | n/a — records a change to the caller's own two-factor sign-in, checked against Supabase |
| `account/site-alert-history.ts` | session | — | n/a — reads the caller's `site_alert.*` audit entries |
| `account/notification-prefs.ts` | key-or-session | — | n/a — reads/writes the caller's `notify_*` columns, including `notify_weekly_fix` (#255) |
| `account/evidence-pack.ts` | key-or-session | Pro and above | ✅ **server** — `planGate(…, "pro")`, rate-limited; PDF never stored (#264) |
| `questionnaires/index.ts`, `questionnaires/[id]/index.ts`, `questionnaires/[id]/export.ts`, `questionnaires/[id]/fill.ts`, `questionnaires/[id]/word.ts` | session only | Pro and above | ✅ **server** — `planGate(…, "pro")` on every route; caller's own questionnaires only (404 otherwise); uploads, filling a Word file and AI wording rate-limited; max 200 questionnaires. Before migration 087 the list answers `enabled: false` and writes answer 503 |
| `suppliers/index.ts`, `suppliers/[id].ts` | session only | Pro and above | ✅ **server** — `planGate(…, "pro")`; caller's own suppliers only (404 otherwise); adding is rate-limited; max 500. Before migration 220 the list answers `enabled: false` and writes answer 503 |
| `kit-watch/index.ts`, `kit-watch/[id].ts`, `kit-watch/alerts/[id].ts` | session only | Pro and above | ✅ **server** — `planGate(…, KIT_WATCH_TIER)` (`src/lib/kitWatch/tier.ts`, `"pro"` until the owner decides the packaging) on every route; caller's own items and alerts only (404 otherwise); saves rate-limited (120 an hour); max 200 items. Before migration 088 the list answers `enabled: false` and writes answer 503 |
| `admin/kit-watch.ts` | admin session | admin | ✅ **server** — `requireAdmin`; lists free-text "other" items and maps one to a catalogue entry (audited `kit_item.mapped`) |
| `findings/assign.ts` | key-or-session | — | n/a — caller's own account; assignee must be the owner or a team member (400 otherwise); `?account=` read for team members (session only) (#249, #250) |
| `findings/accounts.ts` | key-or-session | — | n/a — session lists own account plus each team owner's; an API key gets only its own (#250) |
| `findings/files.ts` | session only | Pro to add; reading and deleting on any plan | ✅ **server** — `planGate`; team members read, acting roles add, whoever added a file or the owner deletes (SC-27) |
| `findings/index.ts` `?account=` | session only | — | ✅ **server** — `callerCanView` (team membership); read-only, 404 off-team (#250) |
| `estate/history.ts` | key-or-session | — | n/a — caller's own data, no plan gate |
| `estate/map.ts` | key-or-session | — | n/a — caller's own data, no plan gate (#265) |
| `lookout/reports/*`, `lookout/report-pdf.ts`, `lookout/report-docx.ts` | session only | — (Lookout is sold by hand; no Lookout plan in code yet) | ✅ **server** — customer's own published reports only, 404 otherwise; the PDF and Word copy share one rate limit (#252) |
| `lookout/contacts/*` | session only | — | n/a — caller's own contacts, 404 otherwise; at most 10; rate-limited |
| `lookalikes/index.ts` | session only | — | n/a — caller's own lookalike domains, 404 otherwise; rate-limited |
| `threats/software/*` | session only | Pro | ✅ **server** — `threatAccountAccess` on every method: your own parts lists, or `?account=` a team's; auditors and members only read, and never a list kept for a client; choosing a client needs Agency; 404 otherwise; rate-limited |
| `account/ticket-integration.ts` | session only | — | ❌ no plan gate — not advertised as tier-specific anywhere; not gated by this pass, needs an explicit product decision |
| `account/target-auth.ts` | session only | Agency (POST only) | ✅ **server** — `planGate(…, "agency")` → 403; DELETE stays available regardless of plan |
| `account/branding-logo.ts` | session only | Agency | ✅ **server**: `planGate(…, "agency")`. Shows, saves and removes the agency's own logo; PNG or JPEG only, checked by `clientLogos.ts` |
| `team/invite-domains.ts` | session only | max 10 domains | n/a — the team's owner only (404 for anyone else), any plan: which email domains people can be invited from (migration 205). Checked in `team/members.ts` when inviting and in `team/invites/accept.ts` when joining |
| `team/access-review.ts` | session only | — | n/a — the team's owner only (404 for anyone else), any plan: who is on the team, confirming it, and how often to be reminded (migration 204). The confirmed list goes in the activity log |
| `team.ts` / `team/members.ts` | session only | max 25 members; Agency (create/invite only) | ✅ **server** (E-02, fixed) — `team.ts`'s `createTeam` and `team/members.ts`'s `invite` both use `planGate(…, "agency")` (the latter checks the team *owner's* plan, not the caller's, since an admin-role member could invite on an owner's behalf); role changes/removal/viewing stay available regardless of plan. `PATCH /api/team` lets the owner require two-factor sign-in from a date, enforced in `teamTwoStep.ts` and the database (migration 146); it isn't gated by plan. Everyone joins by accepting a one-time link (`team/invites/accept.ts`, which also takes `view` and `decline`), with or without an account already; the plan and the 25-member limit are checked when inviting and again when accepting, and the reply never says whether the address has an account |

### Billing

| Route | Auth | Notes |
|---|---|---|
| `stripe/create-checkout-session.ts` | Bearer session JWT | **503 `checkout_unavailable` until `STRIPE_PRICE_BASIC/PRO/AGENCY` (and `STRIPE_SECRET_KEY`) are set** — blocks paid sign-up; the customer sees "sign-up isn't open yet" with a contact link, the missing variable goes to the server log |
| `stripe/customer-portal.ts` | Bearer session JWT | 404 if no `stripe_customer_id` |
| `stripe/webhook.ts` | Stripe signature | Plan defaults to `"basic"` on missing metadata — a metadata-less event silently *downgrades* an Agency customer |

### Admin (all `requireAdmin`, 403 otherwise) 🔒

`admin/overview.ts`, `customers.ts`, `scans.ts`, `queue.ts`, `metrics.ts`,
`audit.ts`, `contacts.ts`, `blog.ts`, `blog/[slug].ts`,
`blog/upload-image.ts`, `lookout/reports/index.ts` and `lookout/reports/[id].ts`
(drafting and publishing Lookout reports; `customer` accepts an email or
user id since #256), `lookout/report-pdf.ts` (draft previews, #252). All now call the shared `requireAdmin()` —
`overview.ts`/`contacts.ts` previously hand-rolled their own check, fixed
(`docs/ENHANCEMENTS.md` E-08, 2026-08-28).

### Public / unauthenticated

| Route | Notes |
|---|---|
| `badge/[scanId].ts` | Public SVG badge, service-role read, exposes only the score. Never 500s — renders a "no data" badge on failure |
| `reports/[token].ts` | Token *is* the credential; expiry-checked, audit-logged |
| `contact.ts` | Rate-limited by IP (10/hour, own `"contact"` namespace — `docs/ENHANCEMENTS.md` E-05, fixed). No CAPTCHA/honeypot beyond that, judged sufficient for current volume |
| `health.ts` | Supabase/Stripe/queue-depth sub-checks, 200/503, booleans and counts only — never a raw error message. Fixed (`docs/ENHANCEMENTS.md` E-04, 2026-09-04) |

### Service-token (cron)

No entries — the last one (`send-monthly-digest.ts`) is no longer an HTTP
route (`docs/ENHANCEMENTS.md` E-11, 2026-09-05: converted to a bare script,
`src/scripts/send-monthly-digest.ts`, run directly against Supabase by
`.github/workflows/monthly-digest.yml` — same pattern as the daily blog/
weekly newsletter, see CLAUDE.md's "Content generation" section — to fix
the same N+1-query execution-ceiling risk).

### Public REST v1 (`/api/v1/`)

Full endpoint reference: `docs/API.md`. Summary here for gating purposes
only — none of these are plan-gated beyond the same free-tier scan cap and
rate limit as `run-scan.ts`.

| Endpoint | Method | Notes |
|---|---|---|
| `v1/scans` | POST | Queues a scan, 202. Same free-tier + rate-limit + SSRF + ownership checks as `run-scan.ts` |
| `v1/scans` | GET | Lists caller's scans |
| `v1/scans/{id}` | GET | Full report incl. New/Fixed diff |
| `v1/scans/{id}/export` | GET | CSV/JSON export |
| `v1/targets/{host}/trend` | GET | Score history |
| `v1/activity` | GET | The account's own activity log, oldest first, for its own tools. `activity:read`, opt-in. Every plan |
| `v1/software-lists` | GET, POST | A build's own software parts list. Unlike the rest here, **Pro** — `threatExposuresGate`, as the page. `threats:read` to list, `software:write` to send; caller's own lists; 30 checks an hour, shared with the page |

Packaged GitHub Action: `../action/` (outside `hebridescyber-app/`) —
`action.yml` + `index.js`, dependency-free, polls `GET /api/v1/scans/{id}`,
fails the build only on newly-introduced findings. `mode: parts-list` sends the
build's SBOM, and fails only if `fail-on` is set.

---

## 5. Dashboard / account capabilities

| Capability | Component | Plan gate | Enforcement |
|---|---|---|---|
| First-run onboarding checklist | `OnboardingChecklist.tsx`, rendered on the dashboard for any authenticated account | — (useful pre-subscription too) | n/a — not a gated capability. Fixed (`docs/ENHANCEMENTS.md` E-16, 2026-08-28) |
| Site checked at `/check` is waiting after sign-up | `checkedSite.ts`; saved by `InstantCheck.tsx` when they press "Create a free account", read by `OnboardingChecklist.tsx` and `DomainVerification.tsx` | — | n/a — kept in the visitor's own browser for a day; it only fills in the box, and the domain still has to be verified (CM-06) |
| Multi-target fleet overview | `FleetOverview.tsx`, rendered on the dashboard for any account with 2+ monitored targets | — (same access as monitored targets themselves — Basic 1/Pro 3/Agency 15, so in practice mostly a Pro/Agency-visible view) | n/a — not separately gated, just naturally needs 2+ targets to have anything to show. Fixed (`docs/ENHANCEMENTS.md` E-27, 2026-09-04) |
| Findings-by-category / compliance-coverage trend | `ComplianceTrend.tsx`, rendered on the dashboard alongside `ScoreTrend` | — | n/a — not a gated capability. Fixed (`docs/ENHANCEMENTS.md` E-28, 2026-09-04) |
| Per-plan monitored-site cap | `MonitoredTargets.tsx`, rendered for any active plan in `dashboard/page.tsx` | Basic 1 / Pro 3 / Agency 15 / Tier A 15 / Lookout Essentials 3 / Lookout Assured 10 (the app's copy is `src/lib/entitlements.ts`; the Lookout limits are approved, to be reviewed after the first pilot; the scanner plans' are still defaults, see `018_monitored_targets_plan_cap.sql`) | ✅ **server** — `monitored_targets_cap()` + the table's INSERT policy (migrations 018, 047 and 119) reject an over-cap insert regardless of client; UI reads the same function via RPC so the displayed count can't drift from what's enforced |
| Sites kept when a plan gets smaller (SC-33) | `siteLimits.ts`, run hourly by `enqueue-scheduled-scans.ts`; `PausedSites.tsx` on Assets; `POST /api/account/monitored-sites` | Every plan. Sites over the limit are paused, newest first, with one email (tried again hourly if it fails). Nothing is deleted, the customer can swap which run, and they start again when the plan has room | ✅ **server** — the scheduler and the discovery sweep skip paused sites, and a trigger (migration 145) stops a customer changing `paused_at`. A scan someone starts by hand, and a recheck of one finding or threat, still run on a paused site |
| Monitoring starts by itself (SC-13) | `startMonitoring.ts`, called by `verify-ownership.ts` (proof) and `stripe/webhook.ts` (checkout); `MonitoringNotice.tsx` on the Overview names monitored sites with no current proof | Any active scanner plan, up to its site limit. Lookout sites wait for the onboarding call | ✅ **server** — needs a current proof and an active plan; the limit is checked again after each add |
| **Scheduled scanning for Basic/Pro** | scan cadence enforced in `scanCadence.ts`/`enqueue-scheduled-scans.ts`, keyed off `monitored_targets` rows | Basic weekly, Pro/Agency daily (advertised) | ✅ **UI gap closed** (was the single largest gap between advertised and actual capability, `docs/ROADMAP.md` POC-1) — cadence logic was already correct, the fix was exposing the "add a target" UI to Basic/Pro and adding the cap enforcement above. **Not yet verified against a live staging environment** — POC-1's own verify step (`npm run queue:enqueue-scheduled-scans` with a clock override, assert a `scans` row) hasn't been run since this landed |
| Slack alerts | dashboard form | Pro/Agency | ✅ **server** — `scanExecution.ts`: `if (sub.plan !== "pro" && sub.plan !== "agency") return;` |
| MS Teams alerts | dashboard form | Pro/Agency | ✅ **server**, same function |
| Critical-finding email alert | `scanAlerts.ts` | Any active plan, incl. Basic | ✅ server, deliberately not tier-gated |
| Monthly digest email | `send-monthly-digest.ts` | Any active plan | ✅ server, not tier-gated (advertised as a Basic bullet, but not a differentiator since every tier gets it) |
| Emerging-threat alerts (new CISA KEV CVEs vs each site's latest scan, every 6 h) | `emergingThreats.ts` (pure matching), `emergingThreatAlerts.ts`, `check-emerging-threats.ts` + `emerging-threats.yml`, `GET /api/emerging-threats`, `EmergingThreatsPanel.tsx` on `/dashboard` | Email: any active paid plan; Slack/Teams: Pro/Agency; admins exempt | ✅ server (owner selection + `channelsFor`). NVD configurations + OSV npm ranges; `affected` only for a detected version in range, else `possibly_affected`, never name-only. Needs migration 045 — no-op before it. Tests: `emergingThreats.test.ts`, `emergingThreatAlerts.test.ts`, `techInventory.test.ts`, `threatAlertChannels.test.ts`, `__tests__/api/emerging-threats.test.ts`, `EmergingThreatsPanel.test.tsx` |
| Authenticated scanning | `SiteSignIn.tsx` + `target-auth.ts` | "Optional (Agency)" per `/what-we-check` | ✅ server — `target-auth.ts` uses `planGate(…, "agency")` → 403 on POST; DELETE stays ungated so downgraded accounts can remove a credential |
| Partner Portal (fleet management) | `PartnerPortalPanel.tsx`, rendered on the dashboard | Agency | ⚠️ **client-only** — `{plan === "agency" && ...}` in `dashboard/page.tsx`; component shows only the caller's own RLS-scoped data, so exposure is informational not exploitable (E-39) |
| Asset inventory | `AssetInventory.tsx`, `/dashboard/assets` | — | n/a — not a gated capability; populated by `syncAssetInventory()` post-scan (E-40) |
| Critical path analysis | `CriticalPaths` in scan detail page | — | n/a — not a gated capability (E-41) |
| Multi-framework compliance tabs | `ScanReportView.tsx` framework-tabbed `ComplianceSummary` | — | n/a — not a gated capability (E-41) |
| Fix Wizard | `FixWizard.tsx`, `/dashboard/scans/[id]?wizard=1` | — | n/a — not a gated capability (E-42) |
| Scan diff view | `DiffView.tsx`, `/dashboard/scans/[id]/diff` | — | n/a — not a gated capability (E-43) |
| Score/category history | `/dashboard/scans/history`, `CategorySparklines.tsx` | — | n/a — not a gated capability (E-43) |
| Scan replay | `ReplayButton` in scan detail page | — | n/a — not a gated capability; rate-limited (E-44) |
| Scan profile selector | `ScanProfileConfig` in `MonitoredTargets.tsx` | — (per-target) | n/a — requires monitored-targets access (plan-capped); requires migration 026 for UPDATE RLS (E-46) |
| Extended team roles (developer, auditor) | `TeamSection.tsx`, `team/members.ts` | Agency (team creation) | ✅ server for team creation; roles themselves are ungated once in a team (E-45) |
| Buttons a team role can use | `accountRights.ts`, `useAccountRights.ts` (scan report, scans list, monitored sites) | — | display only; each route still decides, and `accountRights.test.ts` runs nine of them as each role to keep the two in step (SC-34) |
| Add several sites at once (MS-04) | `AddManySites.tsx`, `siteList.ts` | — (plan-capped) | ✅ database — each site is one insert under the same cap policy as adding by hand |
| Overview by tag (PU-08) | `PulsePanel.tsx`, `pulseTags.ts` | Asset register's plans | ✅ server — `GET /api/pulse?tag=` answers `404` for a tag the account doesn't have, or a plan without tags |
| Systems in connected cloud accounts (SC-35), and names in Cloudflare DNS | `CloudCredentialsConfig.tsx`, `account/cloud-systems.ts`, `src/lib/cloudSystems/` | Agency | ✅ server for "Check now", and per account in the daily job (`look-at-cloud-accounts.ts`) |
| Two-factor auth (TOTP) | `TwoFactor.tsx`, `auth.ts` MFA functions | — | ❌ no plan gate (not advertised either — see §7) |
| API keys / webhooks / share links / CSV-JSON export / CI Action | `ApiKeys.tsx`, `Webhooks.tsx`, `ShareLinks.tsx` | — | ❌ **no plan gate at all** — available on free tier |
| Repo connection (dependency/secret/Docker scanning) | `ConnectRepo.tsx` | Pro ("dependency monitoring", advertised) | ✅ **server** for connecting (`connect-repo.ts` POST, Pro and up); consumption is path-gated (see §3). Each repository is linked to one monitored site (site picker, #248) and used only for that site's scans; unlinked ones show a Link control and are never scanned |
| Unlinked-repository prompt | `RepoLinkBanner.tsx` on `/dashboard`; `repo-link-reminders.yml` + `repoLinkReminder.ts` | — | n/a — banner renders only while a repository is unlinked; the email is sent by a manually run workflow (dry run by default), once per connection (`link_reminder_sent_at`, migration 080) (#267) |
| Search findings (SC-06) | `FindingsExplorer.tsx` search box, `applyFilters` in `findingsView.ts`; `q` on `GET /api/findings` and `/api/v1/findings`; kept in saved views | — | n/a — not plan-gated; reads the caller's own list, or a team's they can view |
| Accounts with many sites (SC-06) | `latestScans.ts` and the `latest_scans` view (migration 184): each site's newest scan, however many scans the others have had since. Used by the findings list, estate map, evidence pack, questionnaire answers, portfolio report and Threat Watch rechecks. The list holds up to 50,000 open findings and says so if there are more | — | n/a — the view runs with the reader's own rights, so it shows only the scans they can already see |
| Recheck a finding from the list (MB-06) | `RecheckFinding.tsx`, shared with the scan report; `scans/[id]/retest-finding.ts` | — | ✅ server — as that route; shown to the owner and a team's admins and developers |
| Assign findings to a person | `FindingsExplorer.tsx` person list on each finding, "Assign to" in the bulk bar, "Assigned to" filter and badge; `findings/assign.ts` | — | n/a — not plan-gated; assignees are the owner and team members (team creation is Agency). Needs migration 078; hidden before it (#249) |
| Team members read the owner's findings | `FindingsExplorer.tsx` Account switcher, `findings/accounts.ts`, `findings?account=` | — (needs a team, which is Agency to create) | ✅ server — members and auditors read only; admins and developers can also change a status, comment and recheck; assigning and bulk triage are the owner's; membership checked by `callerCanView`; filter defaults to "Me" (#250) |
| Change history | `SiteHistory.tsx` on `/dashboard/assets/changes`, `estate/history.ts` | — | n/a — not gated; reads stored data only |
| Estate map | `EstateMap.tsx` on `/dashboard/assets`, `estate/map.ts` | — | n/a — not gated; reads stored data only (#265) |
| Device evidence beside Cyber Essentials answers (AG-13) | `CeAssessment.tsx` on `/dashboard/cyber-essentials`, `account/ce-devices.ts`, `deviceAgent/ceEvidence.ts`; also the evidence pack and questionnaire drafts | Pro and above | ✅ server — `deviceAgentGate`, session only, own devices only |
| Cyber Essentials cloud services and certificate date | `CeScopeCards.tsx` on `/dashboard/cyber-essentials`, `account/ce-profile.ts`, `ceRenewalReminders.ts` | All plans | ✅ server — own account only |
| A penetration test's dates as a calendar file | `AddToCalendar.tsx` on the engagement page, `engagements/[id]/calendar.ts` | Customers with an engagement | ✅ server — the engagement's owner and admins, session only |
| Security evidence pack (insurers, questionnaires, Cyber Essentials) | `EvidencePackButton.tsx` on `/dashboard/cyber-essentials`, `account/evidence-pack.ts` | Pro and above | ✅ server — `planGate(…, "pro")` (#264) |
| Security questionnaire autopilot (upload `.xlsx`/`.csv`/`.docx`, rule-first drafts from the customer's own evidence with source, date and confidence, accept/edit/reject review, export with Answer/Evidence/Status columns or accepted answers written into the customer's own Word file (`wordFile.ts`), reuse of accepted answers, optional AI rewording) | `/dashboard/questionnaires`, `/dashboard/questionnaires/[id]` (`QuestionnaireList.tsx`, `QuestionnaireReview.tsx`); `src/lib/questionnaire/`; `questionnaires/*` routes | Pro and above | ✅ server — `planGate(…, "pro")`; migration 087, and 220 for Word (owner read, team members read-only, service-role writes). The Word file isn't kept: it is sent again to be filled in, and refused if its questions have changed. AI rewording only when Azure OpenAI is configured; otherwise the rule-based drafts stand |
| Supplier register (who you rely on, what each can reach, how much you depend on them, contract terms, certificates with end dates, when last reviewed), with an email when a review is due or a certificate is within 30 days of running out | `/dashboard/suppliers` (`SupplierRegister.tsx`); `src/lib/suppliers/`; `suppliers/index.ts`, `suppliers/[id].ts` | Pro and above | ✅ server — `planGate(…, "pro")`, session only, own suppliers only; migration 220 (owner and team read, service-role writes). Max 500. The customer's own record: nothing is scored or checked by us. Answers the questionnaire's "Your suppliers" questions with counts, never names |
| Kit Watch (office kit: KEV and end-of-life alerts only, plain-English steps, "updated" date and note as 14-day patch evidence, days to patch, device-agent devices counted alongside) | `/dashboard/cyber-essentials/kit` (`KitWatch.tsx`), linked from `/dashboard/cyber-essentials`; `src/lib/kitWatch/` (catalogue, evaluation through the CVE index, job, patch evidence); the 6-hourly `check-emerging-threats.ts` run; evidence merged into `assessCeReadiness` (`CeAssessment.tsx`) | Pro and above (packaging an open owner decision) | ✅ server — every route `planGate`d; the job checks Pro-and-up owners only (`kitWatchAllowed`). Needs migration 088 |
| Public threat advisories (`/threats`, `/threats/<slug>`: every published Threat Watch threat, retired ones with a banner; RSS, sitemap and daily-brief mentions) | `src/lib/threatWatch/publicAdvisories.ts`, `advisoryText.ts`, `briefAdvisories.ts`, `src/app/threats/`, `AdvisoryCta.tsx`, `feed.xml/route.ts`, `threats/feed.xml/route.ts`, `sitemap.ts` | Public, no sign-in; "Am I affected?" stays on the plans | ✅ server: service-role read of published snapshots only, whitelisted fields (no rules, safe checks, change notes or exposure data); `THREAT_WATCH_ENABLED` plus the `threat_watch.public_pages` switch, fail closed. Tests: `publicAdvisories.test.ts`, `advisoryText.test.ts`, `briefAdvisories.test.ts`, `threats/**/page.test.tsx`, `AdvisoryCta.test.tsx`, `feed.xml/route.test.ts`, `sitemap.test.ts`, `newsletter.advisories.test.ts`, e2e `threat-advisories.spec.ts` |
| Automatic vulnerability list (`/threats` and `/threats/cve-...`: CISA's KEV additions since 2026-12-15 and qualifying advisories from Microsoft, Oracle, the NCSC and, through NVD, 20 other makers and WordPress plugins, with a summary and fix; search, filters, follow by email without an account, JSON and CSV downloads, our own advisories in CSAF, RSS one item a day in `/feed.xml` and one each in `/threats/feed.xml`, sitemap) | `src/lib/threatWatch/exploitedList.ts`, `publicVulns.ts`, `vulnText.ts`, `vulnKinds.ts`, `vulnFilter.ts`, `src/scripts/sync-exploited-list.ts`, `ThreatBrowser.tsx`, `VulnPage.tsx` | Public, no sign-in; never on a customer's board or in alerts | ✅ server: service-role tables (migrations 102, 110, 161, 162), chosen fields only, `THREAT_WATCH_ENABLED` plus the `threat_watch.public_pages` and `threat_watch.auto_list` switches, fail closed. Tests: `exploitedList.test.ts`, `publicVulns.test.ts`, `vulnText.test.ts`, `vulnFilter.test.ts`, `nvdFeed.test.ts`, `threatFollows.test.ts`, `threat-follows.test.ts`, `listDownload.test.ts`, `csaf.test.ts`, `ThreatBrowser.test.tsx`, `threats/**/page.test.tsx`, `feed.xml/route.test.ts`, `threats/feed.xml/route.test.ts`, `sitemap.test.ts`, RLS `rls.db.test.ts` |
| Weekly "one thing to fix" email | `weeklyFixEmail.ts`, `send-weekly-fix-email.ts`, `weekly-fix-email.yml` (Mon 08:00 UTC); switch in `NotificationPrefsSection.tsx` | Any active subscription | ✅ server — active subscribers only, opt-out via `notify_weekly_fix` (migration 079), skipped if sent in the last 6 days or nothing worth fixing (#255) |
| Lookout reports (customer side) | `/dashboard/lookout`, `/dashboard/lookout/[id]` (Download PDF, estate gallery, lookalike domains, breached accounts; each item can be assigned, commented on, ticketed or accepted, with where it stands today, `ReportItemWork.tsx`) | — (sold by hand; checkout #199 waits on OT-33/34/35/42/43) | ✅ server — own published reports only. Breached-accounts section dark until `HIBP_API_KEY` (OT-17); gallery empty without Azure Blob (#252, #253, #258) |
| Lookout contacts | `LookoutContacts.tsx` on `/dashboard/lookout`; read-only in the admin tab (`LookoutContactsList.tsx`); emails from `lookoutReportNotice.ts` | — (shown on a Lookout plan, or once there is a report) | ✅ server — own contacts only. Contacts are told a report is ready, never what is in it |
| Lookout reports (analyst side) | Admin panel "Lookout reports" tab (`LookoutReportsTab.tsx`): customer by email or id, draft, edit items, publish, "Preview PDF" | admin | ✅ server — `requireAdmin()` (#242, #252, #256) |
| Continue with Google sign-in | `GoogleSignInButton.tsx` on `/login` and `/signup` | — | Hidden unless the `NEXT_PUBLIC_GOOGLE_SIGNIN` repository variable is `true`; waits on OT-63 (#273) |
| Jira/Linear ticketing + auto-close | `TicketIntegration.tsx` | — | ❌ no plan gate |
| ServiceNow ticketing | `src/lib/ticketProviders.ts` | — | ❌ no plan gate — same contract as Jira/Linear |
| GitHub Issues ticketing | `src/lib/ticketProviders.ts` | — | ❌ no plan gate — same contract as Jira/Linear |
| Teams/collaboration (invite, roles) | `TeamSection.tsx` | Agency, per `docs/USER-GUIDE.md` §3.7 | ❌ **none** — also not on the pricing page at all |
| White-label branding (upload) | `BrandingSection.tsx` | Agency | ✅ server (see API table above) |
| White-label applied to PDF | `generate-report.ts` | Agency | ✅ server |
| "Priority support" | — | Agency (advertised) | — no code representation; no SLA field, no routing |

---

## 5b. Enterprise features (Sprints 9–13)

Shipped 2026-09-12 – 2026-09-14. All implemented as pure library modules
with comprehensive test coverage. None are plan-gated — they're available
to any authenticated account. API route wiring is deferred until production
readiness (Sprint 15+); the library layer is complete and tested.

### Identity & Access

| Module | What it does | Code path | Tests |
|---|---|---|---|
| SSO/SAML | **Deleted** (confirmed gone from `src/` as of 2026-10-12; was never wired to a route) | ~~`src/lib/ssoSaml.ts`~~ | n/a |
| RBAC | **Deleted** (2026-10-13; was unwired — no route ever called it) | ~~`src/lib/rbac.ts`~~ | n/a |
| SCIM 2.0 provisioning | **Deleted** (2026-10-13; was unwired) | ~~`src/lib/scimProvisioning.ts`~~ | n/a |
| Webhook secret replacement | **Live** once migration 203 is applied: a new secret is made, tested, then switched to, and events keep the old signature until the switch. Not for Slack or Teams links, which aren't signed | `src/pages/api/webhooks/secret.ts`, `src/pages/api/webhooks/test.ts`, `src/components/Webhooks.tsx` | ✅ `__tests__/api/webhooks/secret.test.ts`, `test.test.ts`, `Webhooks.test.tsx`, `webhookNextSecret.db.test.ts` |
| API key end dates | **Live, per API key** once migration 202 is applied: 30, 90, 180 or 365 days, or none. Enforced in `apiKeys.ts`; an ended key gets the same 401 as an unknown one and can't be turned back on. The owner is emailed 14 days before and once it has ended | `src/lib/apiKeyExpiry.ts`, `src/lib/apiKeys.ts`, `src/lib/apiKeyReminders.ts`, `src/pages/api/keys.ts`, `src/components/ApiKeys.tsx` | ✅ `apiKeys.test.ts`, `apiKeyReminders.test.ts`, `__tests__/api/keys-end-date.test.ts`, `ApiKeys.test.tsx`, `apiKeyEndDates.db.test.ts` |
| IP allowlisting | **Live, per API key** (IPv4 + IPv6). Enforced in `apiAuth.ts`; a refused key gets the same 401 as an unknown one, and the refusal is recorded on the key. Set via `PATCH /api/keys` and the dashboard's API keys panel. Needs migration 042; until then keys stay unrestricted and saving returns 503 | `src/lib/ipAllowlist.ts`, `src/lib/apiAuth.ts`, `src/pages/api/keys.ts`, `src/components/ApiKeys.tsx` | ✅ `ipAllowlist.test.ts`, `apiAuth.test.ts`, `__tests__/api/keys.test.ts`, `ApiKeys.test.tsx` |

### Organization & Multi-tenancy

| Module | What it does | Code path | Tests |
|---|---|---|---|
| Org/workspace model | **Deleted** (confirmed gone from `src/` as of 2026-10-12; was never wired to a route) | ~~`src/lib/orgModel.ts`~~ | n/a |
| MSP portal | **Deleted** (2026-10-13; was unwired) — **don't confuse with the shipped, live Partner Portal** (`PartnerPortalPanel.tsx`, Agency-gated, §5), which is unrelated and unaffected | ~~`src/lib/mspPortal.ts`~~ | n/a |
| Custom scan policies | **Deleted** (2026-10-13; was unwired, no backing table) | ~~`src/lib/customScanPolicies.ts`~~ | n/a |

### Reporting & Compliance

| Module | What it does | Code path | Tests |
|---|---|---|---|
| Monthly one-page summary by email (PU-05) | **Paid plans.** A scheduled report of its own kind that emails the Overview's one-page summary each month, for people who don't sign in. The email carries the same page as text. Counts only, with no finding, site name or evidence | `src/lib/pulseSummaryEmail.ts`, migration 152 | ✅ `pulseSummaryEmail.test.ts`, `scheduled-reports.test.ts` |
| Scheduled reports | Report scheduling (daily/weekly/monthly), recipient management, due-report identification; email, PDF and JSON carry the top 10 of the "fix this first" list | `src/lib/scheduledReports.ts` | ✅ `scheduledReports.test.ts` (7 tests), `scheduledReports.fixFirst.test.ts` |
| "Fix this first" estate rank (P1-2) | **Live, all plans.** One ranked list of open findings across every monitored site, each with a plain-English reason: riskScore's penalty weighted by site criticality/environment (067, set under Assets), internet-facing service, live host and WAF. Triaged and info findings drop out. Dashboard panel, Findings → "Fix first", scheduled report, `GET /api/v1/findings?sort=priority` | `src/lib/estatePriority.ts` | ✅ `estatePriority.test.ts`, `list.test.ts`, `FixFirstPanel.test.tsx` |
| Multi-framework compliance reporting | Per-framework control pass/fail across 7 frameworks (ISO 27001, PCI DSS, Cyber Essentials, OWASP Top 10, CIS Controls v8, NIS2, DORA), overall score, markdown export | `src/lib/complianceReport.ts` | ✅ `complianceReport.test.ts` (5 tests) |
| SLA monitoring | **Live, Agency (admins exempt).** Per-account remediation targets in days (default 15/30/90/180, critical/high per CISA BOD 19-02), open-finding deadlines across sites, median time-to-fix, one email per finding when due soon and when breached. Built on `finding_lifecycle`, synced after every scan; a scan only resolves findings whose producing check it actually ran. `/dashboard/sla`, `GET/PUT /api/account/sla`. Needs migration 043; until then tracking is a no-op and the page says so | `src/lib/slaMonitoring.ts`, `src/lib/findingLifecycle.ts`, `src/lib/slaAlerts.ts`, `src/pages/api/account/sla.ts`, `src/components/SlaDashboard.tsx` | ✅ `slaMonitoring.test.ts`, `findingLifecycle.test.ts`, `slaAlerts.test.ts`, `__tests__/api/account/sla.test.ts`, `SlaDashboard.test.tsx` |
| Finding triage (E-64) | **Live, all plans.** Per finding per site (owner, host, checkId): accepted risk / authorised, false positive, or snoozed (7/30/90 days from the report; any expiry up to a year via the API), always with a reason; Undo. Active triage leaves the report's open list and executive-summary counts (collapsed "Triaged" group), SLA tracking and alerts, new-finding email/on-call alerts, and the GitHub Action's gate; only false positives leave future scores. `triage` field on `GET /api/v1/scans/{id}`, the webhook payload and the CSV/JSON export. `GET/PUT/DELETE /api/findings/triage` (bulk up to 200, audited `finding.triaged`/`finding.untriaged`). Needs migration 046; until then nothing is triaged and writes return 503 | `src/lib/findingTriage.ts`, `src/pages/api/findings/triage.ts`, `src/components/FindingTriage.tsx`, `src/components/ScanReportView.tsx`, `src/lib/slaMonitoring.ts`, `src/lib/scanExecution.ts`, `action/index.js` | ✅ `findingTriage.test.ts`, `__tests__/api/findings/triage.test.ts`, `FindingTriage.test.tsx`, `slaMonitoring.test.ts`, `slaAlerts.test.ts`, `__tests__/api/account/sla.test.ts`, `scanReport.test.ts`, `export.test.ts`, `scanAlerts.test.ts`, `oncallAlerts.test.ts`, `githubAction.test.ts` |
| Risk scoring | **Deleted** (2026-10-13; was unwired — the live scoring path is `scoreFromFindings` in `scanners/index.ts`, not this module) | ~~`src/lib/riskScoring.ts`~~ | n/a |

### Advanced Scanning

| Module | What it does | Code path | Tests |
|---|---|---|---|
| GraphQL scanning | Schema introspection detection, query depth analysis, field suggestion leak detection. **Wired** (PR #12) — runs in `runAllChecks()` on every scan, not just a library module | `src/lib/scanners/graphql.ts` | ✅ `graphql.test.ts` (7 tests) |
| Proof-of-exploit | Safe, verifiable proof generation (open redirect, CORS reflection, reflected XSS, info disclosure). **Wired** (PR #11) — `confirmExploitable()` runs in `scanExecution.ts` on every profile except `safe` | `src/lib/scanners/proofOfExploit.ts`, `xssConfirm.ts` | ✅ covered by scanner tests |
| Attack path map | How rated findings in an engagement could combine, what to fix first, and what couldn't be mapped. Reads stored results only. Tier A, engagement owner | `src/lib/exploitability/chains/`, `src/pages/api/exploitability/chains/`, `ChainMapSection.tsx` | ✅ unit, API and browser tests |
| Way to the stop button | A menu link for anyone with an engagement, and a banner on every page while testing is authorised or under way. No plan or flag hides it, and the link still shows if the list can't be read (EX-11). Engagement owner | `EngagementBanner.tsx`, `AppNav.tsx` | ✅ unit and browser tests |
| Alerts page | Every message we send a customer, who gets it, and whether it is on, off or can't be switched off (MB-05). A test fails when code that sends email isn't on the list. Every signed-in account | `customerMessages.ts`, `dashboard/alerts/page.tsx` | ✅ unit and browser tests |
| Notices page | The alerts we've sent this person in the last 90 days, with the unread count in the menu (PL-13). A test fails when a message is neither recorded nor listed as left out. Every signed-in account | `notices.ts`, `noticeKinds.ts`, `api/notices.ts`, `dashboard/notices/page.tsx`, migration 188 | ✅ unit, database and browser tests |
| Re-check plan | Which rated findings are worth a safe re-check, and what is in the way. Plans only: starts and sends nothing. Admin only | `src/lib/exploitability/simulation/`, `src/pages/api/admin/exploit-simulations/`, `RecheckPlanPanel.tsx` | ✅ unit, API and browser tests |
| Scan frequency | Scan one site every 3 days or every week instead of daily (Assets, per site; plans that scan daily). The scheduler takes the longer of this and the plan's interval | `src/lib/scanCadence.ts`, `ScanFrequencyConfig.tsx`, `api/account/scan-frequency.ts`, migration 147 | `scanCadence.test.ts`, `ScanFrequencyConfig.test.tsx`, `scan-frequency.test.ts`, `enqueue-scheduled-scans.test.ts` |
| Scan windows | When a site's scheduled scans may start (Assets, per site): at least 4 hours, any time zone. Obeyed by `enqueue-scheduled-scans.ts`; `scan-windows.yml` covers windows that are shut at the nightly run | `src/lib/scanWindows.ts`, `ScanWindowConfig.tsx`, `api/account/scan-windows.ts` | ✅ `scanWindows.test.ts`, `ScanWindowConfig.test.tsx`, `scan-windows.test.ts`, `enqueue-scheduled-scans.test.ts` |
| AI tools open to the internet | Looks for AI tools such as Ollama, Open WebUI, n8n and Langflow on the site and their usual ports. Reports one anybody can use without signing in, and one that only shows a sign-in page apart from that | `src/lib/scanners/aiTools.ts` | ✅ `aiTools.test.ts`, bench fixtures `ai-tool-open` and `ai-tool-sign-in` |
| Pages never to visit | A list for each monitored site (Assets, per site) that every scan and recheck keeps to. `fetch` refuses a listed page and any redirect to one, the crawler and browser skip it, ZAP and katana are given the list, and tools that can't keep to one don't run (`KEEPS_TO_LEFT_OUT`). A finding on a listed page is never called fixed, nor one that may have been on such a page (`never_visit_since`) | `src/lib/leftOut.ts`, `leftOutPaths.ts`, `NeverVisitConfig.tsx`, `api/account/never-visit.ts`, migration 218 | ✅ `leftOut.test.ts`, `never-visit.test.ts`, `NeverVisitConfig.test.tsx`, `run-queued-scan-jobs.leftOut.test.ts`, `findingRecheck.test.ts`, `siteLists.db.test.ts`; real tools: `katana.integration.test.ts`, `zap.integration.test.ts` |

### Integrations

| Module | What it does | Code path | Tests |
|---|---|---|---|
| SIEM integration | Sends completed scans, Threat Watch alerts and, once the owner turns it on, the activity log to a customer's own system over HTTPS, as JSON, CEF or LEEF. What their system doesn't accept is sent again every 10 minutes: scans and alerts for 7 days, the activity log until it catches up. The owner gets one email after an hour of failures. No syslog. Agency | `src/lib/siemIntegration.ts`, `siemActivity.ts`, `siemWaiting.ts`, `api/account/siem-integration.ts`, `SiemConnections.tsx`, migrations 208 and 212 | ✅ unit, API, database and browser tests |
| On-call paging | Opens a PagerDuty incident or Opsgenie alert for each new critical finding and for a Threat Watch threat nobody has picked up, and closes a finding's once a later scan confirms the fix. What isn't accepted is sent again every 10 minutes (findings for 7 days, Threat Watch for a day), and the owner gets one email. The owner can send a test and change the key. All plans | `src/lib/oncallAlerts.ts`, `oncallPages.ts`, `oncallWaiting.ts`, `oncallIntegrations.ts`, `api/account/oncall-integration.ts`, `OncallIntegrationConfig.tsx`, migration 214 | ✅ unit, API, database and browser tests |
| CI/CD SDK | Pipeline configuration generation, threshold-based gating, multi-provider support | `src/lib/cicdSdk.ts` | **Deleted** — confirmed gone from `src/` entirely, same as `ssoSaml.ts`/`orgModel.ts` above. The real, live CI/CD integration is `public/ci/hebrides-scan.sh` + per-system templates + `/docs/ci` (see CLAUDE.md "CI templates") — don't confuse the two. |
| ServiceNow tickets | Incident create/get/close/comment via Table API, Basic auth | `src/lib/ticketProviders.ts` | ✅ `ticketProviders.test.ts` (11 tests, shared with GitHub Issues) |
| GitHub Issues tickets | Issue create/get/close/comment via REST API | `src/lib/ticketProviders.ts` | ✅ (same test file) |
| GraphQL API | **Deleted** (2026-10-13; was unwired) — **don't confuse with the shipped, wired GraphQL scanner** (`graphql.ts`, §5 above), which is unrelated and unaffected | ~~`src/lib/graphqlApi.ts`~~ | n/a |
| Audit logging (expanded) | Extended event vocabulary, org-scoped audit trails | `src/lib/audit.ts` (extended) | ✅ `audit.test.ts` |

---

## 6. Plan-gating summary

| Enforcement | Count of rows above |
|---|---|
| ✅ Server-enforced | 11 (free-tier cap, rate limit, Slack, Teams, branding upload, branding-on-PDF, target-auth POST, authenticated-scan POST, team create/invite, connect-repo POST, monitored-targets cap) |
| ⚠️ Client-only / soft | 2 (Partner Portal Agency gate, extended-tool-suite path-gating) |
| ❌ No gate at all | 6 (AI fix, remediation PR, tickets, keys, shares, 2FA) |
| — Intentionally ungated | 7 (webhooks, repo-connection consumption, scan replay, Fix Wizard, asset inventory, diff view, score history — none advertised as tier-specific; rate-limited not plan-gated, per E-02's "don't invent pricing policy" decision) |

**Bottom line (2026-09-13 re-audit)**: plan enforcement has improved
significantly since the first audit (was 14 ❌ + 3 ⚠️). The 3
advertised-but-unenforced gaps (target-auth, team, connect-repo) are now
server-enforced; authenticated scanning is also now Agency-gated
server-side. The remaining 6 ❌ items are capabilities not advertised as
tier-specific anywhere in current copy — gating them would mean inventing
new product policy, not fixing a documented mismatch (`E-02`'s
"intentionally open" decision, confirmed by the account owner). The 7
"intentionally ungated" items are new features shipped 2026-09-11 that
were never advertised as tier-specific. See `docs/ENHANCEMENTS.md` E-02
for the full decision record.

---

## 7. Integrations — required vs optional

| Integration | Required for | Degrades to when unset |
|---|---|---|
| Supabase | Everything — auth, data, RLS | Throws at lazy access; admin routes catch → 403 |
| Stripe | Billing | "Stripe is not configured"; `STRIPE_PRICE_*` unset → 400/500 |
| Azure Blob Storage | Report hosting (optional), image/logo upload (**required**, 503 if unset) | PDF falls back to raw bytes; upload 503s |
| Playwright/Chromium | Page-health check, scheduled-report PDFs (GitHub Actions) | Required for those two features specifically; PDFs downloaded from the site are drawn without it (`htmlPdf.ts`, `evidencePackPdf.ts`) |
| Slack, MS Teams, Jira, Linear, GitHub App/PAT, Azure OpenAI, Upstash Redis, WPScan, Safe Browsing, HIBP, Resend, Google Analytics | Various (see rows above / `docs/architecture.md`) | All degrade gracefully to `not_configured`/disabled — **except** Upstash, which fails **open** (allows the request) when unreachable, silently removing the only cost control on the two rate-limited routes |
| Shodan InternetDB, OSV.dev, crt.sh, Cloudflare DoH, Wayback/CDX, endoflife.date, CISA KEV/NVD/security RSS | Free, keyless, no config | Where a failure could close earlier findings, the module reports `error` or `partial` instead of a clean result (rule 7): crt.sh (`ctLookupFailed`), OSV dependency lookups, endoflife.date and, since #259, Wayback/CDX (`partial`). See `SCANNER-INVENTORY.md` A(b) for each source |
| Supabase Storage bucket `cve-index` (or Azure Blob with `CVE_INDEX_STORE=azure`) | Service CVE matching's local CPE → CVE index (#268) | Lookups answer `error` when the index is missing, half-built or more than 7 days stale |
| Google OAuth (Supabase provider) | "Continue with Google" | Button hidden while `NEXT_PUBLIC_GOOGLE_SIGNIN` is unset (OT-63) |

**Plan gates (2026-10-06).** Every server-side gate goes through `src/lib/planAccess.ts` (`planGate`, `hasProAccess`, `hasAgencyAccess`; `slaAlerts.ts`'s `hasSlaAccess` delegates to it): only an **active** subscription grants a tier, admins are exempt, Agency includes Pro, and a failed lookup is a 500, never an upgrade prompt. Before this, seven routes read `plan` alone, and the Stripe webhook marks a lapsed or cancelled subscription `past_due`/`cancelled` without changing `plan`, so cancelled accounts kept paid features (and white-labelled reports). Still ungated by design, pending an owner decision because no page sells them per tier: AI fix, API keys, share links, ticketing.
