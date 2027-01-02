# Threat Watch: design and phased build plan

**Status: phases 1 to 6, 7a (2026-12-16) and 7b (2026-12-17, migration 103)
built, behind `THREAT_WATCH_ENABLED` (off by default).** The "Built" note under
each phase in §18 says exactly what exists. No page, email, pricing or marketing copy may describe a part of
Threat Watch until the phase that builds it has merged and deployed. Owner decisions are tracked as
OT items in the private repo's `docs/OWNER-TODO.md` (see §17).

Threat Watch is a defensive dashboard for the few major threats each month
that a small business genuinely needs to act on. For each one it answers
"what is it, am I affected, what do I do, and is it fixed?", with evidence.
It never sends attack traffic or exploit payloads, and it never tells a
customer they are "safe".

Contents: 1 Why · 2 Principles · 3 Product (3.8: views, filters and reports) · 4 Data model · 5 Exposure
engine · 6 Multi-tenancy and roles · 7 API and integrations · 8 Alerting ·
9 Audit log · 10 Reliability · 11 Performance and deploy size · 12 Security ·
13 UX · 14 Plans · 15 Testing · 16 Reuse map · 17 Owner decisions ·
18 Phased plan · 19 Not in scope

---

## 1. Why

In early December 2026 three major threats landed within days of each other:

| Name | CVE | Affects | Notes |
|---|---|---|---|
| NemesIIS | CVE-2026-142748 | ASP.NET on IIS | Added to CISA KEV on 2026-12-09 |
| IIS2Bleed | CVE-2026-145705 | HTTP.sys (Windows web stack) | Memory disclosure |
| Java4Shell | CVE-2026-114938 | OpenJDK HotSpot | Needs a specific CPU feature (AVX-512 VBMI) |

Our daily blog briefed all three within a day. The product could not keep up:

- The emerging-threat alert job (E-68) matches new KEV entries against
  each site's latest scan. From outside, an IIS banner gives the product but
  not the .NET patch level, so the best it can say is "IIS seen". That is
  `possibly_affected`, and the customer then has no way to settle it.
- Java and .NET runtimes on internal machines are invisible to a website
  scan. The device agent (P1-5, migration 086) sees installed software but
  not .NET security updates, JDK builds or CPU features.
- There is no single place that shows the threat, every affected host, who
  is fixing it, and proof that it was fixed.

Threat Watch joins what we already have (KEV and EPSS intel, web
fingerprints, service versions, the device agent, Kit Watch, E-79 rechecks,
SLA tracking, reports) into one per-threat workflow, and adds the missing
collectors.

## 2. Principles

1. **Defensive only.** Detection uses version evidence, inventory and
   non-intrusive checks from a fixed allowlist (§5.4). No exploit, payload,
   proof-of-concept or attack detail appears in the product, its docs, its
   alerts or this design. We show a yes/no "public exploit code exists" signal
   from the Exploit-DB and PoC indices. We never link to or quote that code.
2. **Never claim "safe".** The verdicts are Exposed, Possibly exposed, Not
   seen and Couldn't check. "Not seen" always says that it isn't proof.
3. **A failed lookup is an error, never clean** (CLAUDE.md rule 7). A feed
   timeout, an unreadable inventory or a stale agent gives "Couldn't check".
   It never downgrades an existing Exposed record.
4. **Evidence for every verdict:** where it came from, when, what we saw, which
   rule matched, which catalogue version applied, and how confident we are.
5. **Plain English.** A practice manager must understand each card without
   knowing what HTTP.sys is.
6. **Copy only for what is built.** Every customer-facing claim names a
   feature that exists. There is no response-time promise until OT-75 is
   decided.

## 3. Product

### 3.1 Threat board (`/dashboard/threats`)

One card per published threat, newest first, with "Affects you" cards
pinned to the top. Each card shows:

- the name and CVE(s), with a one-paragraph plain-English summary written by
  the curator;
- affected products and versions, as written in the vendor advisory;
- exploitation status: CISA KEV (with the date added), EPSS score and
  percentile, and whether public exploit code exists (yes or no, with a date);
- the fix: the vendor's update or KB number, and any official interim
  mitigation, from `remediationText.ts`-style curated text;
- a link to our blog brief for the threat (`/blog/<slug>`), when there is one;
- **your status:** counts of Exposed, Possibly exposed, Not seen and
  Couldn't check hosts, and how many are fixed.

### 3.2 "Am I affected?" (`/dashboard/threats/[slug]`)

There is one row per asset: a website host, a service on a host, a device
running the agent, or a Kit Watch item. Each row shows:

| Column | Content |
|---|---|
| Asset | Hostname or device name, with its type |
| Verdict | Exposed, Possibly exposed, Not seen or Couldn't check, shown with an icon and text (never colour alone) |
| Confidence | High, Medium or Low, with the reason in words ("Agent reported the installed .NET update list") |
| Why we say this | Expandable: source, observed values, matched rule, catalogue version, when we saw it and when we worked the answer out. On the exposures page, also how bad the flaw is, the chance of attack and the priority for you, each on its own |
| First seen / last checked | Dates, plus "checked 3 hours ago" |
| Fix status | From the fix tracker (§3.4) |

The verdicts:

- **Exposed:** the evidence shows a version or build inside a vulnerable range,
  and every condition the threat needs is met.
- **Possibly exposed:** the affected software is present, but we can't settle
  it. Either the patch level is unknown (for example an IIS banner without the
  .NET patch level), or a condition is unknown, or a condition isn't met today
  but could change. One example: a vulnerable JDK on a virtual machine whose
  current CPU lacks the feature the flaw needs. The VM can move to a host that
  has it, so we still say "patch it", at lower priority.
- **Not seen:** we looked with a working source and didn't see the affected
  software or version. The page always says "That isn't proof it's absent. We
  can only see what our scans and agents can reach."
- **Couldn't check:** the source failed, is stale, or the inventory was
  incomplete. Shown with what to do (for example "The agent on RECEPTION-PC
  hasn't reported for 9 days").

### 3.3 Device-agent collectors

These are new collectors in the Go agent (`agent/internal/collect`), giving
definite answers for internal machines:

- **.NET Framework and .NET runtimes:** the installed release (registry
  release key), the installed runtimes (`dotnet --list-runtimes` equivalent,
  read from the install folders without running anything) and the installed
  security updates and KBs (extending the existing `Hotfix` list).
- **Java runtimes:** every JDK or JRE found in the standard install
  locations, the registry and the `JAVA_HOME`/`PATH` entries: vendor, version,
  build and path. This only reads the `release` file. It never runs `java`.
- **IIS and HTTP.sys:** whether the IIS role is installed, and the
  `http.sys` file version.
- **CPU feature flags:** the set of instruction-set features the CPU reports
  (CPUID on Windows and Linux, `sysctl` on macOS), and whether the machine is a
  virtual machine. Only features named in published threat rules are kept, so
  the payload stays small.

Each collector reports `checked: true|false` separately, so a collector that
failed gives "Couldn't check" for the threats that depend on it, never "Not
seen".

### 3.4 Fix tracker

Per asset and threat:

- **Owner:** a team member, using the existing assignment model (migration
  078).
- **Status:** Open → In progress → Patched (awaiting check) → Verified fixed,
  or Risk accepted (§4.3).
- **Deadline:** 14 days for a threat CISA lists or that is rated critical,
  otherwise the account's own days for that severity. An account on Agency can
  also set 1 to 14 days for assets marked high importance
  (`sla_policies.threat_important_days`, 167), which only ever brings a
  deadline forward. It applies to exposures that open after it's set.
- **Patched date**, entered by the customer or taken from agent evidence (the
  date the KB was installed).
- **Accepted risk:** a reason, an expiry (90 days at most) and approval by a
  second person (§6.3). Accepted risk never counts as patched for Cyber
  Essentials. The UI says so.
- **"Check it's fixed":** enqueues an E-79 same-day recheck of that one asset
  (§5.5) and shows its progress. For a device, it asks the agent to report
  early on its next check-in. If the agent can't be asked, the button explains
  when the next report is due. (Built: the agent can't be asked yet, so it
  always explains.)
- **Cyber Essentials evidence:** patch dates and 14-day outcomes feed the
  "Security update management" control in `cyberEssentialsReadiness.ts`, the
  same way Kit Watch's `kitWatchCeLines` does.

### 3.5 "Patched isn't clean" checklist

This is a short, curated, defensive checklist per threat, shown once the
asset was Exposed at any point. It covers what to do after patching, never
how the attack works. For NemesIIS, for example:

1. Rotate the ASP.NET machine keys on every affected server (link to
   Microsoft's guidance).
2. Review your web server and Windows event logs for the indicators the
   vendor or CISA has published (we link to the advisory; we don't restate
   indicators beyond what the advisory says).
3. If you find anything, escalate: contact your IT supplier or incident
   responder, and report to the NCSC. Links are included.

Each item can be ticked, with who and when. Ticking is recorded in the audit
log. The checklist is guidance, not proof of a clean system, and says so.

### 3.6 Timeline and metrics

Per threat and per asset:

```
Disclosed ── KEV added ── We alerted you ── You patched ── We verified
 (vendor)    (CISA)       (first alert)     (patched_at)   (recheck/agent)
```

The metrics:

- **Time to alert:** from KEV-added (or published, for a curated threat that
  isn't on KEV yet) to our first alert for that customer.
- **Time to fix:** from first alert to verified fixed. Patched but not
  verified is shown separately.
- **Within 14 days:** yes or no per asset, for Cyber Essentials.

Where they appear: the threat page, the Lookout report (a "Major threats this
period" section), the evidence pack and the Agency portfolio. Until OT-75 is
decided, they are shown as measured history only, never as a promise.

### 3.7 Alerting

Urgent alerts for Exposed and Possibly exposed go by email, Teams, Slack and
signed webhooks, with dedupe, routing by severity and an escalation path. See
§8.

### 3.8 Views, filters and reports (phase 7)

This is what makes Threat Watch a working tool for a team with hundreds of
assets, rather than a list to read.

- **One exposures view across every threat** (`/dashboard/threats/exposures`)
  as well as the per-threat page. Both share the same filters, columns and
  actions.
- **Filters:** threat; verdict; confidence; fix status; asset type (website,
  service, device, office kit); tag; criticality; environment; owner
  (including "unassigned"); deadline (overdue, due in 7 days, on time); KEV
  listed; EPSS at or above a value; first seen between two dates; free-text
  search on the asset name. In a URL, filters use ids and fixed values only,
  never an email address.
- **Sort and group:** by priority (the default), due date, first seen or
  asset. Group by threat, asset, owner, tag or (multi-client view) client.
  Columns can be shown or hidden.
- **Saved views:** personal or shared with the team, with one default per
  person. Starter views ship with it: "My open items", "Overdue", "KEV only",
  "Production", "Couldn't check".
- **Priority score (0–100) with its reasons in words**, such as "On CISA's
  list · internet-facing · high-criticality site · high confidence". It
  reuses the "fix this first" weights (`estatePriority.ts`), so a Threat Watch
  exposure and a scan finding rank on the same scale, and Exposed items also
  appear in the existing "fix this first" list.
- **Asset context:** websites take criticality and environment from
  `monitored_targets` (migration 067), as "fix this first" does. Devices and
  office kit get the same two fields. Any asset can carry up to 20 tags (for
  example a department, a site or, for an MSP, a client's own grouping).
- **Bulk actions** on a selection (at most 100 rows): assign, add or remove
  a tag, request a risk acceptance or a "not affected" statement (each still
  needs its approver, §6.3), create tickets, and "check it's fixed" (at most
  25 at once, within the existing recheck rate limits). Each row is audited
  on its own.
- **"What we can't see":** a coverage panel listing websites with no scan in
  14 days, devices whose agent hasn't reported for 7 days, office kit with no
  version recorded, and assets whose verdict is Couldn't check. It's shown on
  the board, because "Not seen" is only as good as what we can see. Under it,
  when CISA's list and the vendor advisories were last read in full and when
  the answers were last worked out (`sourceFreshness.ts`): 12 hours is late,
  and a record we can't read is "Couldn't check". Each exposure also says when
  its answer was worked out, which can be later than the scan behind it.
- **"New flaws in things you run":** a board panel (Pro and up) comparing the
  automatic list (§3.9) with the software and versions last seen on the
  account's websites, services, devices and office kit (`ownedMatches.ts`,
  `ownedList.ts`, `GET /api/threats/listed`). No person has checked these
  entries and they have no match rules, so it only says "Older than the fix"
  or "Check the version". An entry whose fix is installed is counted, not
  listed, and only when the version is later than everything the maker lists. A
  Linux package, an ESR or LTSC release, NetScaler, companion software ("Edge
  WebView2 Runtime") and a version it can't order are always "Check the
  version". Windows is compared only with the update for that version of
  Windows, and one older than any the maker still updates is a check. Flaws in a published threat are left out,
  because the board answers those. Worked out when asked for, stored nowhere,
  and never alerted on: a name match is too weak to email anyone about.
- **Mitigations:** a record of a compensating control ("blocked at the
  firewall", "service turned off") with who and when. It lowers the
  priority score and appears in reports, but it isn't a fix: the exposure
  stays open until it's patched, accepted or shown not affected.
- **"Not affected" statements:** a team admin can mark an exposure not
  affected with one of the five CycloneDX justifications (component not
  present, vulnerable code not present, vulnerable code not in the execute
  path, vulnerable code can't be controlled by an attacker, inline mitigations
  already exist) and a note. It needs a second person's approval, unless
  nobody else on the account could approve (§6.3). It reopens if later
  evidence shows the asset Exposed. Statements
  export as a CycloneDX VEX document per threat.
- **Tickets:** create a ticket (Jira, Linear, GitHub, ServiceNow, through the
  existing ticket integration) from one exposure or in bulk. The ticket is
  closed automatically when the exposure is verified fixed
  (`ticketAutoClose.ts`). When the ticket is resolved in the tracker, a
  "check it's fixed" recheck is queued: by polling on the existing ticket
  sync cadence now, and by the inbound tracker webhooks when gap P2-8 builds
  them.
- **Reports:** a report builder that takes a saved view and a choice of
  sections:
  - one-page board summary;
  - headline metrics;
  - by threat;
  - by asset;
  - overdue items;
  - accepted risks and "not affected" statements with their approvers;
  - mitigations;
  - coverage gaps;
  - trends.

  Each report runs now (PDF, CSV or JSON) or on a schedule (daily, weekly or
  monthly) to chosen recipients, through the existing scheduled-reports job.
- **Trends:** percentage fixed within the deadline, median time to fix, and
  open Exposed over time, by month, from `threat_exposure_events`. They
  appear on the dashboard and in reports.

### 3.9 Public advisory pages

Design: `docs/superpowers/specs/2026-12-19-public-threat-advisories-design.md`.
Every published threat is public at `/threats/<slug>`, and listed at
`/threats` (owner decision 2026-12-19: always public, no per-threat switch).
Retired threats keep their page with a "No longer tracked" banner.

- **Content:** the published snapshot only, read server-side through
  `src/lib/threatWatch/publicAdvisories.ts`. The snapshot's rules, safe checks
  and change note, exposure data and authors never leave the server. No anon
  RLS policy is added.
- **What's changed:** a dated log on each advisory (`changeLog.ts`), worked out
  by comparing its published versions: CVEs added, fix advice updated, our
  automatic check going live. It adds the days CISA listed a CVE, exploit code
  was first seen in public, and we stopped tracking it. Fixed sentences only:
  never the change note, nor what a rule matches. Left out if any version
  can't be read.
- **Call to action:** sign-up plus the general free check, with the line that
  the free check doesn't test for the vulnerability. Signed-in customers get a
  link to their own "Am I affected?" page.
  Retired threats offer sign-up only, since the engine no longer checks them.
- **Address:** a threat's slug is fixed at its first publish (`saveDraft`
  answers `409`), because the brief and the feed link to it for good.
- **Menu links:** the header and footer link to `/threats` only while the
  pages are on (`advisoryNav.ts`, read at most once a minute, hidden if the
  read fails or takes over a second).
- **Also:** new advisories go into `/feed.xml` (30 days, keyed on first
  publish), the sitemap, and the daily brief's "New from Hebrides Cyber"
  section (threats first published the day before). Retired threats are never
  announced.
- **Threats-only feed:** `/threats/feed.xml` has one item for each published
  advisory and each entry on the automatic list, at most 100. The `/threats`
  page links to it.
- **Gated** by `THREAT_WATCH_ENABLED` and the `threat_watch.public_pages`
  kill switch. An unreadable switch counts as off, and the pages return 404.
  Results are cached in process for 5 minutes.

#### The automatic list

Design: `docs/superpowers/specs/2026-12-23-exploited-now-design.md`. The first
part of `/threats` is automatic: every CVE CISA has added to its KEV list since
2026-12-15, plus the vendor and NCSC advisories that qualify for a draft
(§20.3), one entry per CVE, for 60 days. Each keeps its own page at
`/threats/cve-...`.

- **Separate from threats:** it reads `exploited_vulnerabilities` (migration
  110) and `threat_advisory_facts` (102), never `threats`, so nothing here
  reaches the engine or an alert. The board only compares it with what an
  account runs (§3.8). Drafts stay drafts.
- **Sync:** `emerging-threats.yml`, every six hours. The vendor step stores the
  facts; the last step, `sync-exploited-list.ts` (`exploitedList.ts`), copies
  CISA's list and removes what CISA withdraws. Both stamp `threat_watch_runs`.
  The page shows CISA's last check, and warns when either failed or CISA's is
  over 12 hours old.
- **Text:** `vulnText.ts` picks fixed sentences by stored fact: who reports it,
  what that kind of flaw can do (`vulnKinds.ts`), the score, the affected
  versions and the named updates. CISA's description is quoted. No AI, and a
  vendor's silence is reported as such.
- **Search and filters** (`vulnFilter.ts`, `ThreatBrowser.tsx`): status, vendor,
  type of flaw, weakness (CWE), likelihood (EPSS), date, source and order, over the automatic entries and our own
  advisories. Kept in the address. Misspellings are forgiven only when nothing
  matches as typed, never for a term with a digit in it.
- **Weakness and likelihood** (123): the CWEs are the ones CISA states, and the
  scores are FIRST's. An entry without one never matches that filter. No feed
  states ATT&CK techniques, so there is no filter for them.
- **Saved searches** (142): someone signed in can ask for an email when
  something new matches a search (`threatSearches.ts`, sent by
  `send-threat-search-emails.ts` after the sync). One email a day at most, each
  entry once. What is about to go out is recorded first and put back if the
  send fails. Near spellings are left out. On Pro and up each search can go to
  Slack, Teams or webhooks instead (211, `threatSearchChannels.ts`), after each
  update of the list. If the channel or the plan goes, it is emailed again.
- **Following without an account** (162): "Follow Cisco" on `/threats` takes an
  email address and the filters (`threatFollows.ts`, `/api/threat-follows`).
  One confirmation goes out, and nothing else until its button is pressed, as
  mail filters open links. The answer never says whether an address is known.
  Every email has a link to stop, and mail apps' own unsubscribe button works
  (RFC 8058); stopping deletes the row, and a request nobody confirms goes
  after 7 days. Limits: 10 requests an hour per caller, 3 a day per address,
  20 confirmations and 40 list emails a day in all, 10 follows an address.
  The last two protect the sending allowance alerts depend on: whoever waited
  longest goes first, and the job's log warns when someone has to wait.
- **As data:** `/threats/list.json` and `/threats/list.csv` give the list, with
  the same filters as the page's address (`listDownload.ts`). Each of our own
  advisories is also at `/threats/csaf/hc-<slug>.json` in CSAF 2.0 (`csaf.ts`),
  profile `csaf_base`. It holds only what the published version says.
- **Our advisory wins:** the list links to a published threat with the same
  CVE, and the CVE's address redirects to it.
- **RSS** gets one item a day (14 days); the **sitemap** gets every CVE page.
- **Switch:** `threat_watch.auto_list` hides it without touching our own
  advisories. `threat_watch.public_pages` hides both.

## 4. Data model

All tables have RLS on (rule 23). There are six new migrations, named but not
numbered: the implementer takes the next free number with the `/migration`
skill. Kit Watch takes 088 on its branch. Every migration must re-apply
idempotently (rule 24) and gets `rls.db.test.ts` entries.

### 4.1 Threat catalogue (migration `threat_catalogue`)

The catalogue is curated and versioned. It answers "threat → CVEs → product
match rules → safe checks → guidance → sources".

| Table | Purpose | Key columns |
|---|---|---|
| `threats` | One major threat | `id`, `slug` (unique), `name`, `status` (`draft`, `published`, `retired`), `severity` (`critical`, `high`, `medium`), `summary`, `affected_text`, `fix_text`, `mitigation_text`, `blog_slug`, `disclosed_at`, `published_at`, `retired_at`, `current_version`, `origin` (`kev_auto`, `advisory_auto` (§20), `curated`), `created_by`, `updated_at` |
| `threat_cves` | CVEs a threat covers | `threat_id`, `cve_id` (checked `^CVE-\d{4}-\d+$`), `kev_date_added`, `epss`, `epss_percentile`, `public_exploit_seen_at`, `intel_refreshed_at`. Unique `(threat_id, cve_id)` |
| `threat_versions` | Immutable snapshot of a published threat | `threat_id`, `version` (int), `snapshot` (jsonb: rules, checks, guidance, checklist), `published_by`, `published_at`, `change_note`. Unique `(threat_id, version)` |
| `threat_match_rules` | Declarative rules (§5.2) for the draft being edited | `threat_id`, `rule` (jsonb, validated by a zod schema in code), `position` |
| `threat_safe_checks` | Allowlisted non-intrusive checks (§5.4) | `threat_id`, `check_key` (must exist in the code allowlist), `position` |
| `threat_guidance` | Fix steps and the "patched isn't clean" checklist | `threat_id`, `kind` (`fix`, `after_patch`), `position`, `text`, `link_url` |
| `threat_sources` | Citations | `threat_id`, `kind` (`vendor`, `cisa`, `ncsc`, `nvd`, `blog`), `url`, `title`, `retrieved_at` |

**Versioning.** Curators edit the draft rows. Publishing writes a new
`threat_versions` snapshot and bumps `threats.current_version`. Matching
always reads a snapshot, never the draft, so a half-edited rule can't change
a customer's verdict. Each exposure records the version it was evaluated
against. Publishing a new version enqueues a re-evaluation (§10.1).

**Auto-seed from KEV.** The 6-hourly emerging-threat run creates a `draft`
threat (`origin: kev_auto`) for each new KEV entry. It prefills the CVE, the
KEV fields, EPSS and NVD-derived match rules built with `buildCveTechRanges`
(the same ranges E-68 uses). Drafts don't appear on the board. Existing E-68
alerts carry on unchanged for every KEV entry, so nothing is lost while a
draft waits for review. A curator publishes the few that are major. A
published threat can also be created by hand, before KEV listing, from a
vendor advisory. Since E-83, Microsoft, Oracle and NCSC advisories are drafted
automatically too (`origin: advisory_auto`, §20), and a later KEV listing
enriches that draft rather than creating a second one.

**Admin curation screen.** A new "Threats" tab in the admin panel lists
drafts (newest KEV first) and published and retired threats. Each threat has
an editor for summary, rules, checks, guidance and sources, a **dry-run
preview** ("this version would make 4 assets Exposed and 11 Possibly exposed
across 9 accounts", counts only), and publish and retire buttons. Admin
routes live under `src/pages/api/admin/threats/**`.

**RLS.** Published rows of `threats`, `threat_cves`, `threat_versions`,
`threat_guidance` and `threat_sources` are readable by any authenticated
user (the threat itself isn't customer data). Drafts and
`threat_match_rules`/`threat_safe_checks` are service-role only, so
customers never see unpublished drafts. All writes go through admin routes
with the service role.

### 4.2 Exposure records (migration `threat_exposures`)

| Table | Purpose | Key columns |
|---|---|---|
| `threat_assets` | A stable key for anything we can assess | `id`, `owner`, `kind` (`web_host`, `service`, `device`, `kit_item`), `asset_key` (`host`, `host:port/proto`, `device:<uuid>`, `kit:<uuid>`), `label`, `last_seen_at`. Unique `(owner, kind, asset_key)` |
| `threat_exposures` | One row per (owner, threat, asset) | `id`, `owner`, `threat_id`, `asset_id`, `verdict` (`exposed`, `possibly_exposed`, `not_seen`, `error`), `confidence` (`high`, `medium`, `low`), `reason` (enum, §5.3), `evidence` (jsonb, ≤ 32 KB), `evidence_hash`, `catalogue_version`, `status` (§4.3), `assignee`, `first_seen_at`, `last_checked_at`, `last_changed_at`, `first_alerted_at`, `patched_at`, `verified_at`, `due_at`, `sla_breached_at`, `accepted_until`. Unique `(owner, threat_id, asset_id)` |
| `threat_exposure_events` | Append-only history: verdict changes, status changes, checks, alerts | `id`, `exposure_id`, `owner`, `at`, `kind`, `from_value`, `to_value`, `actor` (null for the system), `detail` (jsonb) |
| `threat_owner_summaries` | Per-owner, per-threat counts kept by the job, for a fast board | `owner`, `threat_id`, `exposed`, `possibly`, `not_seen`, `error`, `fixed`, `updated_at` |

**SLA timers.** `due_at` is `first_seen_at + 14 days` for KEV-listed or
critical threats (the Cyber Essentials rule), and otherwise follows the
account's existing SLA policy (`slaMonitoring.ts`). `sla_breached_at` is
stamped by the job, which also feeds the existing `/dashboard/sla` tracker
and `slaAlerts.ts`.

### 4.3 Exposure state machine

There are two separate axes. The **verdict** is what the evidence says now;
only the engine sets it. The **status** is where the fix stands; people and
the engine set it.

```
              verdict worsens / evidence returns
         ┌──────────────────────────────────────────┐
         ▼                                          │
      open ──► in_progress ──► patched_unverified ──► verified_fixed
        │            │                 │                    │
        │            └────────┬────────┘                    │
        ▼                     ▼                             │
  risk_requested ──► risk_accepted ── expiry ──► open       │
        │ (rejected)                                        │
        └──► open                                           │
                                                            │
   not_seen with no positive fix evidence ──► no_longer_seen┘ (closes,
                                                              never "fixed")
```

The rules, which live in one pure function `transitionExposure()` with a test
per edge:

- A new Exposed or Possibly exposed record starts `open`.
- `verified_fixed` needs **positive** evidence of a fixed version or build
  (agent KB present, a banner or version outside the range, a safe check
  reporting the patched behaviour). Not seeing the software isn't enough:
  that gives `no_longer_seen`, a closed state labelled "No longer seen, not
  confirmed fixed".
- `error` never changes the status and never closes anything. It only stamps
  `last_checked_at` with the failure in the event log (rule 7).
- `patched_unverified` goes back to `in_progress` when evidence collected
  after it was set still shows Exposed: the patch didn't work.
- If a verified or closed record turns Exposed again, it reopens to `open`
  with a `reopened` event and alerts again. A confirmed fix also reopens on
  Possibly exposed when an affected version is back in view, but not when the
  version is only hidden.
- `risk_accepted` needs an approver (§6.3) and an `accepted_until` at most 90
  days ahead. A daily job reopens expired acceptances.
- Status writes happen only through API routes, which call
  `transitionExposure()` and refuse invalid edges with `409`.
- For display, filters and boards, these statuses map onto the scan-finding
  vocabulary (E-81, [`FINDING-WORKFLOW.md`](FINDING-WORKFLOW.md) §8):
  `patched_unverified` is "Awaiting validation", `not_affected` is "Not
  applicable", and `verified_fixed` and `no_longer_seen` are "Resolved".

### 4.4 Supporting tables

(Phase 7's tables are in §4.5.)

- Migration `threat_alerting`: `threat_alert_routes` (per-owner routing,
  §8.2), `threat_alerts` (the dedupe ledger, §8.3), `webhook_deliveries`
  (§7.3), `webhooks.events text[]` (event subscription, default
  `{scan.completed}` so existing webhooks are unchanged), and
  `api_keys.scopes text[]` (§7.1).
- Migration `threat_fix_tracker`: `threat_risk_acceptances` (requester,
  approver, reason, `requested_at`, `decided_at`, `expires_at`, decision),
  `threat_checklist_progress` (`exposure_id`, `item_position`, `item_text`,
  `completed_by`, `completed_at`) and `threat_rechecks` (the asset, its
  checks, the scan job, the outcome).
- Migration `threat_eval_jobs`: the evaluation queue and the job watermark
  (§10.1). It may fold into `threat_exposures` if the implementer prefers
  fewer migrations.
- Device-agent facts need no new table if `agent_inventories.inventory`
  (jsonb) carries them. If phase 4 finds it needs indexed lookups, it adds
  migration `agent_device_facts` (`device_id`, `kind`, `key`, `value`,
  `collected_at`).

### 4.5 Views, context and reports (migration `threat_views_reports`, phase 7)

Phase 7a built this with three changes: tags, criticality and environment are
on the asset register, saved views are `saved_views` with a `scope`, and the
two `vex_` columns wait for phase 7b (§18, Phase 7a, "Built").

| Table or change | Purpose | Key columns |
|---|---|---|
| `threat_saved_views` | Saved filters, sort, grouping and columns | `id`, `owner`, `created_by`, `name` (1–80), `shared` (bool), `is_default`, `filters` (jsonb, validated by the shared zod filter schema, ≤ 4 KB), `sort`, `group_by`, `columns` (text[]), `created_at`, `updated_at`. Unique `(owner, created_by, name)` |
| `threat_assets` + `tags`, `criticality`, `environment` | Asset context for devices and kit | `tags text[]` (≤ 20, each ≤ 40 characters), `criticality` (`low`, `normal`, `high`, as in 067) and `environment` (as in 067). For websites both stay null and are read from `monitored_targets`, so there is one source of truth |
| `threat_exposures` + `priority`, `vex_justification`, `vex_detail` | Sortable priority and the "not affected" statement | `priority smallint` (0–100, written by the engine), `vex_justification` (the five CycloneDX values), `vex_detail` (≤ 1,000 characters) |
| `threat_exposure_mitigations` | Compensating controls | `id`, `exposure_id`, `owner`, `description` (≤ 500), `recorded_by`, `recorded_at`, `removed_at` |
| `threat_risk_acceptances` + `kind` | One approval flow for both | `kind` (`accept_risk`, `not_affected`) |
| `scheduled_reports` + `kind`, `threat_view_id`, `sections` | Threat Watch reports on the existing scheduler | `kind` (`scan` by default, so existing rows don't change; `threat_watch`), `threat_view_id` (null for scan reports), `sections` (jsonb, validated) |

The state machine (§4.3) gains one status, `not_affected`, reached only
through an approved request, closed like `risk_accepted`. It reopens to
`open` when the verdict becomes Exposed on new evidence (a different
`evidence_hash`). It counts as "not applicable" for Cyber Essentials, never
as patched.

Tickets reuse `ticket_links` (016) with `check_id` set to
`threat_watch.<slug>` and `target_host` to the asset key, so no new ticket
table is needed.

**RLS:** `threat_saved_views` is readable by its creator, and by anyone who
passes `caller_can_view_owner(owner)` when `shared` is true. Writes go
through API routes, which let a person edit their own views and let a team
admin edit shared ones. `threat_exposure_mitigations` follows
`threat_exposures`. Each gets an `rls.db.test.ts` entry.

## 5. Exposure engine

### 5.1 Inputs (all existing, plus phase 4)

| Source | What it gives | Where from |
|---|---|---|
| Web fingerprints | Product and version per host (IIS, ASP.NET headers, frameworks) | `techInventory.ts` → `TechObservation`, `fingerprint.ts`, latest scan per host |
| Service versions | Product and version per open port | `networkExposure`/nmap service findings, estate map |
| Kit Watch items | Declared office kit with a version | `kit_watch` tables (migration 088 on its branch), `kit:<id>` observations |
| Device agent | Installed software, hotfixes, OS build, plus .NET, JDK, IIS and CPU facts (phase 4) | `agent_inventories`, `deviceAgent/matching.ts` |
| Safe checks | Non-intrusive confirmation of version or patched behaviour | E-79 recheck, exposure-profile nuclei (§5.4) |

### 5.2 Match rules

Rules are declarative JSON, validated with zod (already a dependency).
Code is never evaluated from the database. The shape:

```json
{
  "id": "nemesiis-agent-kb",
  "source": "agent_dotnet_update",
  "product": "dotnet_framework",
  "applies_if": { "os_family": "windows", "iis_installed": true },
  "vulnerable_if": { "kb_missing_any": ["KB…"], "release_in": [{ "gte": "…", "lt": "…" }] },
  "fixed_if": { "kb_present_any": ["KB…"] },
  "requires": [{ "cpu_feature": "avx512vbmi", "unknown_means": "possibly" }],
  "verdict_when_vulnerable": "exposed",
  "confidence": "high"
}
```

The sources are `web_tech`, `service`, `kit_item`, `agent_software`,
`agent_dotnet_update`, `agent_java_runtime`, `agent_http_sys` and
`agent_cpu_feature`. Version ranges reuse `VersionRange` and
`versionInRange()` from `emergingThreats.ts`. Placeholders (`…`) above are
filled from the vendor advisory by the curator. They aren't part of this
design.

### 5.3 Evaluation

`evaluateThreat(snapshot, observations) → Assessment[]` is a pure function.
For each asset it takes the strongest applicable rule:

1. Any source errored or is stale → `error`, unless another healthy source
   gives a definite answer.
2. A rule's `vulnerable_if` holds and all `requires` hold → **Exposed**.
3. `vulnerable_if` holds and a `requires` condition is unknown or not met
   today → **Possibly exposed** (`reason: condition_unknown` /
   `condition_not_met_now`).
4. Product present, version unknown or partial, or distro-packaged →
   **Possibly exposed** (`reason: version_unknown`, `partial_version`,
   `distro_packaged`), matching `assessObservation()`'s existing tiers.
5. `fixed_if` holds → **Not seen** with positive fix evidence. This can
   verify a fix.
6. A healthy source saw no affected product → **Not seen**.

**Priority (phase 7).** `threatPriority()` in
`src/lib/threatWatch/priority.ts` is a pure function. It starts from the
verdict (Exposed above Possibly exposed), adds KEV listing, EPSS and
confidence, then applies `estatePriority.ts`'s multipliers for criticality,
environment and internet-facing. A recorded mitigation lowers it. It returns
the score and the list of factors, which `explainFactors()` turns into the
words shown in the UI. The engine stores the score on each exposure so lists
can sort and paginate on it.

Confidence: agent-reported facts are **High**. A version from a banner or
service is **Medium**. Product-only evidence is **Low**. The reason enum is
stored and shown in words.

### 5.4 Safe checks

`src/lib/threatWatch/safeChecks.ts` holds a **code-reviewed allowlist** of
nuclei template IDs and built-in version probes. The catalogue can only
reference keys from that list, so admin curation can't add a template.
Every allowlisted template must:

- pass the `exposure` profile filter (`NON_INTRUSIVE_TAGS`, the `-etags`
  exclusions and `-ni` in `src/worker/tools/nuclei.ts`), checked by a unit
  test that loads each template's tags;
- be detection- or version-only, never send a payload, and be pinned by ID
  and template version;
- have a bench fixture and expectation (rule 14).

Safe checks run only inside the worker (§10), only against verified domains
the customer owns, and only via E-79's recheck path.

### 5.5 "Check it's fixed" (E-79 dependency)

The button calls `POST /api/threats/exposures/{id}/recheck`, which enqueues
an E-79 same-day recheck job for that host with `profile: exposure` plus the
threat's allowlisted checks only. It is rate limited to one per asset per
hour and ten per account per hour. The worker runs it, the engine
re-evaluates, and the result lands as an event. Phase 5 shipped before E-79,
with its own `threat_rechecks` table (§18 "Phase 5"). E-79 has since shipped
with `exposure_rechecks` (migration 098). The two stay separate: a
`threat_rechecks` row is one asset, asked for by a person; an
`exposure_rechecks` row is one host, queued by a KEV addition.

Both run through `src/lib/versionRecheck.ts`, which only reads versions: the
page, its scripts and Drupal's or Joomla's own version file, plus the open
ports and the versions their services announce when the check needs them. It
doesn't run the passive suite, so it sends no test logins and looks for no
exposed files. What it read goes in `version_reads`, and its scan ends as
`rechecked`, not `completed` (migration 100). It has no findings, score or
report, and nothing that looks for a site's latest scan can pick it up.
Threat Watch and the emerging-threat run read it through `scanEvidence.ts`.
An error page, or a page that loads only once, counts as Couldn't check.
A scan that couldn't read all of a site's scripts can't close an exposure to a
script library (`unreadTech`), and says nothing about the rest of the site.

### 5.6 Per-scan snapshot in the scan report

Every completed scan is also tested against the published threats, and the
answer is kept with the scan as `scan_results.results.threat_watch`
(`src/lib/threatWatch/scanSnapshot.ts`, taken by `scanSnapshotLoad.ts` in
`executeScan()` right before the result is stored).

- It runs `assessScanHost()` (§5.3's engine on that one scan's fingerprint,
  web-app and nmap results) against `loadPublishedSnapshots()`. Only threats
  with a `web_tech` or `service` rule apply; device and kit sources aren't
  in a scan.
- It is a **point-in-time record**: a report keeps saying what was true when
  the scan ran. The board and "Am I affected?" stay the source of truth for
  what is open now, and the hourly engine stays the only writer of
  `threat_exposures`.
- A match is **not a finding** and doesn't change the score: the same CVE can
  already be a finding from the scan's own CVE checks. The section names
  those findings instead (`relatedFindingIds()`, by shared CVE).
- Exposed, Possibly exposed and Couldn't check are listed (at most 50
  threats, 20 assets each); Not seen is counted with its caveat, never
  called safe. A failed service scan is shown as "Couldn't check services".
- Status `off` (THREAT_WATCH_ENABLED off, or the `threat_watch.board` kill
  switch), `not_on_plan` (below `THREAT_EXPOSURES_TIER`, Pro), `error` (the
  plan or catalogue couldn't be read: "Couldn't check", never "nothing
  matched") or `checked`. It never throws and never fails a scan.
- Shown in the scan page (`ScanThreatWatchSection`), the PDF
  (`renderThreatWatchHtml()`, Pro and up), and as `threat_watch` on
  `GET /api/v1/scans/{id}`, the scan-completed webhook and the share link
  (`docs/API.md`). Scans from before it have no snapshot and show nothing.
- The scan workers read `THREAT_WATCH_ENABLED`: the Actions worker steps pass
  the repository variable, and the Container Apps Job takes it in
  `scan_worker_settings`.

## 6. Multi-tenancy and roles

### 6.1 Tenancy key

Every customer-data table carries `owner` (the account) and is filtered by
it. Access goes through **one** SQL helper and **one** TypeScript helper:

- SQL: `public.caller_can_view_owner(owner uuid) returns boolean`,
  `SECURITY DEFINER`, `stable`. It returns true for the account itself or a
  member of that account's team. It reads `team_members` inside the function,
  never inline in a policy (rule 25, as 007 and 047 do).
- TS: `callerCanView` / `callerCanActFor` (`teamAccess.ts`).

**MSP-ready.** When gap P2-6 (organisations and client workspaces) lands, its
staged migration adds `workspace_id` beside `owner` on every table and
changes these two helpers to check workspace membership. Threat Watch needs
no rewrite: its policies and routes call only the helpers, and its unique
keys are `(owner, …)`, which P2-6 extends to `(workspace_id, …)` like every
other table.

### 6.2 Roles

These are the same roles as findings, with no new vocabulary:

| Action | Account owner | Team admin / developer | Team member / auditor (viewer) |
|---|---|---|---|
| View board, exposures, evidence, timeline | ✓ | ✓ | ✓ |
| Assign, change status, enter patched date | ✓ | ✓ | – |
| Request a risk acceptance | ✓ | ✓ | – |
| Approve a risk acceptance | ✓ | admin only | – |
| "Check it's fixed" (costs a recheck) | ✓ | ✓ | – |
| Alert routes, webhooks, API keys | ✓ | – | – |
| Curate threats | platform admins only | | |

### 6.3 Two-person risk acceptance

The requester and approver must be different people. The approver is the
account owner or a team admin. A single-user account approves its own request
after a typed confirmation, and the record says "self-approved". Approving,
rejecting and expiring are all audited.

A "not affected" statement (phase 7b) follows the same rule, decided by
whether anyone else on the account could approve: an owner whose team has no
admin approves their own, with no typed confirmation. That is worked out from
the team at approval time, never stored. A self-approved statement says so in
the audit log, on the fix tracker and in the VEX export. It stays valid when
the account later gains an admin; statements asked for after that need the
admin.

### 6.4 RLS summary

- `threat_exposures`, `threat_assets`, `threat_exposure_events`,
  `threat_owner_summaries`, `threat_risk_acceptances`,
  `threat_checklist_progress` and `threat_rechecks`: `SELECT` where
  `caller_can_view_owner(owner)`. No client write policies: writes go
  through API routes with the service role.
- `threat_alert_routes`, `threat_alerts` and `webhook_deliveries`: owner
  read only (`auth.uid() = owner`). Secrets are never in these tables.
- `threat_eval_jobs`: service-role only.
- Each gets an `rls.db.test.ts` entry and a cross-tenant denial test.

## 7. API and integrations

### 7.1 Scoped API keys

Migration `threat_alerting` adds `api_keys.scopes text[]`. Existing keys
get `{scans:read, scans:write, findings:read, threats:read}`, which keeps
today's behaviour and adds read-only threats. New keys choose scopes at
creation. `threats:write` (status and assignment changes) is opt-in.
`authenticateApiRequest` gains a required-scope argument and answers `403
insufficient_scope`. IP allowlists (migration 042) and `getClientIp` (rule
18) are unchanged.

### 7.2 Endpoints (documented in `docs/API.md` in phase 3)

| Method and path | Scope | Answer |
|---|---|---|
| `GET /api/v1/threats` | `threats:read` | Published threats, with your per-threat counts. `?status=affects_me`. Cursor-paginated (`limit` ≤ 100, `cursor`) |
| `GET /api/v1/threats/{slug}` | `threats:read` | One threat: summary, CVEs, KEV, EPSS, fix, sources, current version |
| `GET /api/v1/threats/{slug}/exposures` | `threats:read` | Your exposures: asset, verdict, confidence, reason, evidence summary, status, dates. Filters `verdict`, `status`, `asset_kind`. Cursor-paginated |
| `PATCH /api/v1/threats/{slug}/exposures/{id}` | `threats:write` | `status`, `assignee`, `patched_at`. Invalid transition `409`. Risk acceptance stays session-only, because it needs a person |

Phase 7 adds:

| Method and path | Scope | Answer |
|---|---|---|
| `GET /api/v1/threats/exposures` | `threats:read` | Exposures across every threat, with the same filters as the dashboard (the shared zod schema), sorted by priority by default. Cursor-paginated |
| `GET /api/v1/threats/{slug}/vex` | `threats:read` | CycloneDX 1.5 VEX for that threat, built with `sbomExport.ts`'s analysis object |
| `GET /POST /PATCH /DELETE /api/threats/views` | Session only | Saved views |
| `GET /api/threats/report?view=…&format=pdf\|csv\|json&sections=…` | Session only | Run a report now. Rate limited, because it renders a PDF |

Rate limits use the existing per-account limiter (`rateLimit.ts`, Upstash
in production). Errors follow the existing envelope, with unexpected
failures through `respondInternalError` (rule 31). A cross-tenant ID answers
`404`, never `403`.

### 7.3 Signed webhooks with retries

The existing signature (`hc-signature: t=…,v1=HMAC-SHA256`) stays, with three
additions:

- **Events:** `threat.exposure.opened`, `threat.exposure.changed` (verdict
  or status) and `threat.exposure.resolved`. Webhooks subscribe through
  `webhooks.events`.
- **A queue in place of the inline retry:** each send writes a
  `webhook_deliveries` row (`event_id`, `attempt`, `next_attempt_at`,
  `status`, `response_code`, `error`, `duration_ms`). The worker delivers with
  backoff at 1 minute, 5 minutes, 30 minutes, 2 hours and 12 hours, then marks
  the row `dead`. Each request carries `hc-delivery-id` and `hc-event-id`, so
  receivers can dedupe. The existing 20-consecutive-failures auto-disable
  stays.
- **A failed-delivery view** under Integrations → Webhooks: the last 30 days
  of deliveries, with status, response code and a **Redeliver** button
  (audited, rate limited).

`scan.completed` keeps its current inline behaviour until the queue has
proved itself. Moving it is a follow-up, not part of this plan.

### 7.4 SIEM

`siemIntegration.ts` gains the same three event types as SIEM event types.
They reuse `forwardToSiem`, so Splunk, Sentinel and the generic HTTP
collector get them with no new integration.

## 8. Alerting

### 8.1 Channels

These are existing senders only: `email.ts` (Resend), `slack.ts`,
`msTeams.ts`, webhooks (§7.3), the SIEM, and on-call rows in
`ticket_integrations` (PagerDuty or Opsgenie, read with
`findTicketIntegration()`, rule 21).

### 8.2 Routing (`threat_alert_routes`)

The defaults need no setup:

| Verdict and threat | Default route |
|---|---|
| Exposed, KEV or critical | Urgent: email to the owner and team admins, plus Slack, Teams, webhooks and SIEM |
| Exposed, other | Email to the owner, plus Slack, Teams and webhooks |
| Possibly exposed | One email per threat per account (a digest of the hosts), plus Slack and Teams |
| Couldn't check (lasting 48 hours or more) | Included in the weekly fix email, never urgent |

Owners can override each row per channel, and add recipients from their team.

### 8.3 Dedupe

The ledger `threat_alerts` is unique on
`(owner, threat_id, asset_id, verdict_rank)`. An alert goes once per asset per
verdict level. A **Possibly → Exposed upgrade re-alerts**, closing E-68's
open follow-up. Reopening after a fix re-alerts. Like E-68, `notified_at` is
stamped only after a delivery succeeds, so a failed send is tried again and a
delivered one never repeats. There are nine tries over three days
(`RETRY_AFTER_HOURS`), the most serious alerts first. Several assets on one
threat in one run send as one message.

An exposure is saved before its history, and alerts are read from the history.
So each run also looks for open exposures from the last 7 days that have no
ledger row, and alerts them as if they had just opened. One that changed less
than an hour ago is left, as its history may still be on its way.

Links in every message carry `?account=`, so they open the account the alert is
about for someone who is on its team.

### 8.4 Escalation

If an Exposed KEV or critical exposure is still `open` and unassigned 24
hours after the first alert (or after it was made, if a channel is still
failing), the job sends an escalation to the team admins
and the on-call integration, if there is one. If it is still `open` at 7 days,
the job escalates again, and the item appears at the top of the weekly fix
email. Escalation timings are per-account settings with these defaults.

**Assignments.** Giving an exposure to someone else sends them one email and one
notice, with a count and a link but no threat or asset name
(`assignedNotice.ts`). A bulk assignment is one message.

### 8.4a Likelihood history (migration 140)

`likelihood.ts` keeps how each CVE's EPSS score has moved. Both six-hourly
refreshes record the days it changed by a whole point or more, at most 60 a CVE
(`cve_likelihood`), so the table doesn't grow with time. The board, the advisory
pages and the automatic pages then say, for example, "Up from 2% on 25 Nov 2026
to 34% now", against 30 days ago or the first score kept. If the history can't
be read, they say nothing about it.

### 8.5 Change alerts (migration 123)

`changeAlerts.ts` tells an account when something changes about a published
threat it has an unfixed exposure to, first seen before the change:

- **Likelihood:** a CVE's EPSS score rises by 0.2 or more, or crosses 0.5,
  measured from the score last alerted on (`threat_cves.epss_alert_base`). A
  slow drift adds up; a fall never alerts.
- **Fix advice:** a source changes the fixes or workarounds in an advisory it
  revised. A first sighting, an older revision or an empty answer doesn't count.
- **A new stage** (167): exploit code for a CVE becomes public, CISA lists it as
  used in attacks, or CISA ties it to ransomware. Each is told once. What was
  already true when we first looked a CVE up isn't news, and that first look
  isn't done until CISA's list and both exploit indexes were read. Nor is
  anything after 14 days without a look, or an old CISA date we read late. The message says that
  exploit code exists, and never links to it.

One message per account and threat, by email, Slack and Teams, through the same
routing and lease as §8.3. The ledger `threat_change_alerts` stops repeats and
retries only the channel that failed. `threat_alert_routes.change_alerts`
switches it off, and what happened while it was off is never sent later.

**The person responsible for the asset** (`alertResponsible.ts`, AR-07). With
`threat_alert_routes.email_responsible` on (Pro and up, off by default), each
team member the asset register names as an asset's owner gets their own email
about their assets only, on the routes with email on. Never for a device, which
only the account owner may see, nor for someone who has left the team.
`threat_alerts.channels_sent` holds `person:<id>` once theirs has gone, so a
retry repeats nobody's. Reminders and the change alerts above don't go to them.

### 8.6 Alert history and the review queue

- **What we sent.** `GET /api/threats/alert-history` (`alertHistory.ts`), under
  the alert settings: 90 days of alerts sent, reminders, ones we gave up on and
  ones still waiting. Sent and failed ones come from `audit_logs`, because the
  ledger drops an exposure's rows once it is dealt with. The raw send error
  stays on the server: it can hold a webhook address.
- **Drafts waiting for us.** `draftDue.ts` gives each draft a review target: a
  day when exploited, three for a CVSS of 9 or more, otherwise two weeks. The
  admin tab shows and sorts by it, and `threat-drafts-due.yml` emails us daily
  while any are due or being exploited. These are our own targets, not a promise to customers.

## 9. Audit log

All writes go through `logAuditEvent` (`audit.ts`), best-effort, never gating
the action (rule 22). The vocabulary uses the stable `"<resource>.<verb>"`
form:

| Action | When |
|---|---|
| `threat.drafted` | KEV auto-seed created a draft |
| `threat.published` / `threat.updated` / `threat.retired` | Curator actions (metadata: version, change note) |
| `threat_exposure.opened` | First Exposed or Possibly exposed |
| `threat_exposure.verdict_changed` | Engine changed the verdict |
| `threat_exposure.status_changed` | Person or engine changed the status |
| `threat_exposure.assigned` | Assignee set or cleared |
| `threat_exposure.recheck_requested` / `threat_exposure.verified` | "Check it's fixed" and its outcome |
| `threat_risk.requested` / `threat_risk.approved` / `threat_risk.rejected` / `threat_risk.expired` | Risk acceptance |
| `threat_exposure.rechecked` | A recheck finished, with its result |
| `threat_checklist.item_completed` / `threat_checklist.item_reopened` | Checklist tick and untick |
| `threat_alert.sent` / `threat_alert.failed` / `threat_alert.escalated` | Alerts |
| `webhook_delivery.redelivered` / `webhook_delivery.dead` | Webhooks |
| `threat_alert_route.updated` / `api_key.scopes_changed` | Settings |
| `threat_view.created` / `threat_view.updated` / `threat_view.deleted` | Saved views (phase 7a) |
| `asset.tagged` / `asset.untagged` / `asset.context_changed` / `asset_tag.created` / `asset_tag.deleted` | Tags, criticality, environment (the asset register's names) |
| `threat_exposure.mitigation_recorded` / `threat_exposure.mitigation_removed` | Mitigations |
| `threat_risk.not_affected_requested` / `threat_risk.not_affected_approved` | "Not affected" statements |
| `threat_ticket.created` / `threat_exposure.bulk_action` | Tickets (phase 7b) and bulk actions (one event that ties the selection together, as well as one per row changed) |
| `threat_report.run` / `threat_report.scheduled` / `threat_report.sent` | Reports |
| `threat_portfolio.exported` | The multi-client CSV, on the caller's own account (metadata: how many accounts and threats) |

Engine-driven events have `actor: null` with `metadata.source` set to the job
name. **Export:** `GET /api/account/audit-export?prefix=threat&format=csv|json`
(session, account owner or a team admin or auditor, the account's own rows, 366
days per request, rate limited; see "activity log" in [API.md](API.md)). Admins keep the existing Audit tab.
`threat_exposure_events` is the customer-visible history. The audit log is
the tamper-evident record.

## 10. Reliability

### 10.1 Where the work runs

Matching never runs in a request. API routes only enqueue (rule from the scan
flow: Azure SWA Free-tier function limits).

- `threat_eval_jobs` is a queue claimed with `FOR UPDATE SKIP LOCKED`, the
  same pattern as `scan_jobs`. Each job is one of: re-evaluate an owner after
  a scan completes or an agent reports; re-evaluate everyone for a
  newly published version; refresh intel; or an E-79 recheck result.
- A new script, `src/scripts/run-threat-watch.ts`
  (`createScriptSupabase()`, rule 32), runs from `emerging-threats.yml` right
  after the existing KEV check (the same run, so KEV additions are evaluated
  the moment they're drafted). It also runs from the scan worker's batch, so
  post-scan re-evaluation doesn't wait 6 hours.

### 10.2 Idempotency

- The job key is `(kind, owner, threat_id, catalogue_version, input_hash)`, with
  a unique index, so double enqueues collapse.
- The engine upserts on `(owner, threat_id, asset_id)` and writes an event
  only when the verdict, status or `evidence_hash` actually changed, so a
  re-run is a no-op.
- Alerts are guarded by the `threat_alerts` ledger (§8.3), and webhooks by
  `event_id`.

### 10.3 Catch-up for missed cron runs

GitHub skipped `daily-blog` on 2026-12-01 and 2026-12-11. Scheduled
workflows can be skipped or delayed without warning. So:

- A **watermark** (`threat_watch_runs`: `job`, `last_success_at`) replaces
  fixed look-backs. The KEV window is `max(3 days, now − last_success_at +
  6 hours)`, so a skipped run is covered by the next.
- `emerging-threats.yml` has a backup cron line an hour after each main one,
  run with `--skip-if-recent` (built in phase 2). GitHub delivers every
  scheduled workflow here only 1–2 times a day whatever its cron (§20.8), so
  cron lines alone don't give the cadence. A schedule watchdog (E-83)
  dispatches the workflow when no run has started in the last 3 hours.
- A **staleness check** in the existing daily `db-size-guard` style emails the
  admin when `last_success_at` is older than 12 hours, for the engine, the
  exploited-flaws list and the vendor advisories alike (not the advisories
  while they are switched off), and the admin panel shows each with its last
  error (`loadRunHealth`). Customers see it too (TW-12): past the same limit the board and
  each threat's page carry a "running late" notice, and "not checked yet"
  always says when the last complete check was.

### 10.4 Kill switch and feature flag

- `THREAT_WATCH_ENABLED` (env, default off) hides every page and route
  (`404`) and stops the jobs. This lets each phase merge dark.
- An admin kill switch row (the `tool_kill_switches` pattern) has separate
  switches for `threat_watch.alerts`, `threat_watch.safe_checks`,
  `threat_watch.webhooks`, `threat_watch.public_pages` (the public advisory
  pages, feed items, sitemap entries and brief section, §3.9) and
  `threat_watch.auto_list` (the automatic list, §3.9), so one
  misbehaving part can be stopped without a deploy.

### 10.5 Errors and monitoring

- Sentry: `@sentry/nextjs` in routes, `workerSentry.ts` in scripts, with
  `sentryScrub.ts` applied. Evidence JSON is never attached to an event.
- A job exits 1 when a source failed on the last chance to evaluate (the
  `check-emerging-threats.ts` convention), so the workflow goes red rather
  than quietly skipping.

### 10.6 Retention

| Data | Kept |
|---|---|
| Published threats and versions | Indefinitely (public information) |
| `threat_exposures` (open) | While the asset exists |
| Closed exposures and `threat_exposure_events` | 365 days after closing, matching `SCAN_RESULTS_RETENTION_DAYS` |
| `webhook_deliveries` | 30 days |
| `threat_eval_jobs` | 14 days after completion |
| Audit log | 12 months, like the rest of the audit log (`src/lib/auditRetention.ts`) |

These are added to `cleanup-retention.ts`. Account erasure (`erase-user-data.ts`)
deletes everything by `owner` cascade. The privacy notice wording is OT-76.

## 11. Performance and deploy size

- **Queries:** every list is cursor-paginated on `(last_changed_at desc, id)`.
  The indexes are:
  - `threat_exposures (owner, threat_id, verdict)`
  - `threat_exposures (owner, status, due_at)` where status is open
  - `threat_exposures (threat_id)` for the curator dry run
  - `threat_exposure_events (exposure_id, at desc)`
  - `threat_alerts (owner) where notified_at is null`
  - `webhook_deliveries (status, next_attempt_at)`
  - phase 7: `threat_exposures (owner, priority desc, id)` for the default
    sort, `threat_exposures (owner, due_at)` for the deadline filters,
    `threat_assets using gin (tags)`, and `threat_saved_views (owner,
    created_by)`
- **Filters** run only on indexed columns or on the summaries. Free-text
  search is a prefix match on the asset label. A filter that would need a
  full scan is refused by the filter schema rather than allowed to run slow.
- **Reports** render in the scheduled-reports worker, never in a request,
  except "run now", which is rate limited and capped at 5,000 rows (CSV) or
  500 rows (PDF), with the full set available as CSV.
- **Board** reads `threat_owner_summaries`, never counts on request.
- **The engine** loads observations per owner, once per job, and evaluates
  all published threats against them in memory (tens of threats, hundreds of
  assets).
- **Evidence** is capped at 32 KB per exposure, with the full inventory kept
  only in `agent_inventories`.
- **Deploy size: no new npm dependencies.** Master's Azure SWA deploy has
  failed since 2026-12-03 (the run for #310), probably because a large
  dependency took the app over SWA's size limit. Threat Watch uses only what
  is installed: zod, the Supabase client, Sentry and the existing
  non-Chromium PDF renderers from #302 and #303. Each phase's PR states its
  built-size delta, and phase 1 must not merge while the deploy is still
  red, so the cause stays easy to find.

## 12. Security

| Rule | How Threat Watch follows it |
|---|---|
| 7: a failed lookup is `error` | `error` verdict, no status change, no closure, job exits 1 on a last-chance failure (§4.3, §10.5) |
| 16: service-role key never client-side | All writes are API routes with `supabaseAdmin`. Pages read through RLS with the anon client or through routes |
| 17: plan gating via `planAccess.ts` | `src/lib/threatWatch/access.ts` wraps `planGate` with the tiers in §14. The worker checks it too (a lapsed account stops getting alerts). Never gates on `plan` alone |
| 18: `getClientIp` | All new routes' rate limits and API-key IP allowlists |
| 20: stored secrets sealed | No new secret types. Webhook secrets and Slack/Teams URLs stay in existing sealed columns. If the routing table ever stores a channel URL, it is added to `STRING_SECRET_TARGETS` |
| 23: RLS on every table | §6.4, with `rls.db.test.ts` entries |
| 25: no self-referencing policy | `caller_can_view_owner()` is `SECURITY DEFINER` |
| 31: `respondInternalError` | Every non-admin route |
| CSP nonce | No new inline scripts. If a page needs one, it takes the nonce from `headers().get("x-nonce")`. `csp.spec.ts` covers the new pages |

Also:

- **Agent input:** new inventory fields are validated in
  `inventorySchema.ts` (lengths, enums, caps: 50 runtimes, 200 KBs, 64 CPU
  flags), and unknown keys are dropped.
- **Curation:** admin-only routes. Rule JSON is validated with zod on write,
  and safe-check keys are checked against the code allowlist.
- **Webhook targets:** validated with `webhookUrlValidation.ts` (https only,
  no private addresses), as today.
- **Content:** no exploit detail in the catalogue. The curator guidance in
  the admin editor says so. Free-text fields are rendered as text, never as
  HTML.

## 13. UX

- **WCAG 2.2 AA:** verdicts use an icon plus text, never colour alone. All
  controls are keyboard-operable with a visible focus. Targets are at least
  24×24 px. Live regions announce recheck progress. Expanders for evidence
  are real buttons with `aria-expanded`.
- **Mobile:** the exposure table uses the existing mobile table pattern
  (`ARCHITECTURE-NOTES.md`): cards on a phone, asset first, then verdict.
  Controls are at least 44 px tall under `md`, not only WCAG's 24. The threat
  page runs in the order someone acts: what it is, am I affected, the fix,
  after you update, then history, exploitation detail and sources. A board
  card shows one CVE on a phone, the worst, and points to the rest.
  `tests/e2e/threats.mobile.spec.ts` checks all this at 360 px; new Threat
  Watch screens add themselves there.
- **States:** a skeleton while loading. Empty states:
  - "No major threats are on the board right now. We publish one when a
    serious flaw affects the kind of software small businesses run."
  - "We have nothing to check yet. Add a site, list your office kit, or
    install the device agent."
  - The error state names the failed source and what to do.
- **Themes:** light and dark through the theme tokens (`text-cybertext`,
  `cybermuted`, `danger`, `warning`), never `text-white`. It renders inside
  `AppShell` with no page chrome of its own.
- **Plain English:** "Exposed: the version we saw is one the fix doesn't
  cover". "Possibly exposed: we can see IIS but not whether the December
  update is installed. Install the device agent on this server to find out."
  No jargon without a one-line explanation.

## 14. Plans

**Decided (owner, 2026-12-12): Threat Watch is included in the plans, not a
paid add-on, with the split below.** There is no separate price or Stripe
product (OT-74, closed):

| Feature | Basic | Pro | Agency | Lookout Essentials | Lookout Assured |
|---|---|---|---|---|---|
| Threat board (cards, summaries, fixes) | ✓ | ✓ | ✓ | ✓ | ✓ |
| Email alert for Exposed or Possibly exposed (as E-68 today) | ✓ | ✓ | ✓ | ✓ | ✓ |
| "Am I affected?" per host, with evidence | – | ✓ | ✓ | ✓ | ✓ |
| Fix tracker, checklist, timeline | – | ✓ | ✓ | ✓ | ✓ |
| Slack, Teams, webhooks, escalation | – | ✓ | ✓ | ✓ | ✓ |
| Device collectors | follows the device agent's gate (`DEVICE_AGENT_TIER`, OT-72) |||||
| "Check it's fixed" | – | ✓ | ✓ | ✓ (exposure profile) | ✓ (exposure profile) |
| API and SIEM | – | – | ✓ | – | ✓ |
| Threat section in the Lookout report | – | – | – | ✓ | ✓ |
| Multi-client view | – | – | ✓ | – | ✓ |
| Filters, saved views, priority, tags, bulk actions, coverage panel (phase 7) | – | ✓ | ✓ | ✓ | ✓ |
| Mitigations, "not affected" statements, tickets (phase 7) | – | ✓ | ✓ | ✓ | ✓ |
| Report builder, scheduled reports, trends (phase 7) | – | ✓ | ✓ | ✓ | ✓ |
| Cross-threat exposures API and VEX export (phase 7) | – | – | ✓ | – | ✓ |

Since the public advisory pages (§3.9), a threat's card content (summary,
fixes, sources) is public. What the plans pay for is "Am I affected?", the
alerts and the fix tracking. The product page (`/threat-watch`) carries a short
version of this table: change both together.

Phase 7's rows follow the confirmed split: per-host tools on Pro and up and
both Lookout plans, API on Agency and Lookout Assured.

This matches the existing `PLANS_FOR_TIER` nesting (Pro includes both Lookout
plans; Agency includes Lookout Assured), so gating is `planGate(…, "pro")` or
`"agency"` with no new tier, and nothing to add to checkout.

## 15. Testing

Coverage thresholds only go up (rule 4). Each phase includes:

- **Unit tests (Vitest), next to each module:** the rule schema,
  `evaluateThreat()` (one test per reason and verdict, plus `error`
  precedence), `transitionExposure()` (every edge, including refusals),
  routing, dedupe, escalation timing, the scope check, webhook backoff,
  catch-up watermark maths, and the safe-check allowlist against
  `NON_INTRUSIVE_TAGS`. API route tests go under `src/__tests__/api/`.
- **DB and RLS tests (`tests/db/`):** each new table has an owner, team
  viewer, team admin and other-account case. Viewers can't write. Drafts are
  invisible to customers. The migration re-applies idempotently.
- **E2E (Playwright, mocked Supabase, rule 30):** board, detail, empty and
  error states, mobile layout, dark theme, keyboard flow for the evidence
  expander and the status change, and the CSP spec on the new pages.
  `threats-auth.spec.ts` has the first visit and the keyboard paths;
  `threats-journeys-auth.spec.ts` failed loads, a fix through to confirmed,
  risk acceptance, team accounts, alert settings, the Cyber Essentials
  evidence and the admin's curation; `threats.mobile.spec.ts` the 360 px
  layout. `threats-access.spec.ts` mocks nothing: it asks the built server's
  own routes to refuse a caller, so add each new route to its list. Build mock
  data with `helpers/threats.ts`, which is typed as what the API returns, so a
  field the server doesn't send fails `tsc`.
- **Bench fixtures (rule 14):** for each published rule source, a fixture and
  expectation. Examples: an IIS banner giving Possibly exposed; an agent
  inventory with and without the KB; a JDK in range with the CPU feature
  present, absent and unknown; a stale agent giving Couldn't check. Every
  allowlisted nuclei template also gets a fixture.
- **Phase 7:** the filter schema (every filter, and refusal of unindexed
  ones); `threatPriority()` (each factor, ties, mitigations) checked against
  `estatePriority.ts` for the same inputs; saved-view RLS (personal views
  hidden from teammates, shared views visible, viewers can't edit);
  the `not_affected` transitions and their reopening; bulk-action caps and
  per-row audit; report rendering for each section, empty and full; e2e for
  the filter bar, saving a view, bulk select on a phone, and the report
  builder.
- **Go tests (`agent/internal/collect`):** testdata for registry and release
  files on each OS, CPU flag parsing, and the `checked: false` path.

## 16. Reuse map

| Existing | Used for |
|---|---|
| `emergingThreats.ts` | `parseVersion`, `versionInRange`, `buildCveTechRanges`, `assessObservation` tiers, `matchHost` |
| `emerging_threat_alerts` (045) and `emergingThreatAlerts.ts` `recordAndNotify` | Kept for every KEV entry. Threat Watch's ledger is separate but shares the senders. Kit Watch's `kit_item_id` and `cleared_at` columns show the clearing rule we copy |
| `check-emerging-threats.ts` / `emerging-threats.yml` | Hosts the KEV auto-seed and the Threat Watch run (§10.1) |
| `threatIntel.ts` | KEV (`loadKev`), EPSS, the Exploit-DB and PoC-in-GitHub indices (a yes/no signal only) |
| `techInventory.ts`, `fingerprint.ts` | Web observations |
| `estateMap.ts` | Asset list and labels per host |
| Kit Watch (`src/lib/kitWatch/`, branch `claude/kit-watch-d9ffc6`, migration 088, not yet merged) | `kit:<id>` observations, `patchEvidence.ts` and the CE-line pattern |
| Device agent (`agent/`, 086, `deviceAgent/matching.ts`, `match-device-inventories.ts`, `cveIndex.ts`, `endOfLife.ts`) | Inventory transport, validation and the hourly match job (extended in phase 4) |
| E-79 (`docs/ENHANCEMENTS.md`, queued) | Same-day recheck for "Check it's fixed" |
| `src/worker/tools/nuclei.ts` exposure mode | The filter every safe check must pass |
| `remediationText.ts` | House style for fix text. Threat fix text is curated in the catalogue |
| `slack.ts`, `msTeams.ts`, `email.ts`, `webhooks.ts`, `siemIntegration.ts`, `findTicketIntegration()` | Alert delivery |
| `slaMonitoring.ts`, `slaAlerts.ts`, `/dashboard/sla` | SLA timers |
| Assignment (078), `teamAccess.ts`, `findingTriage` acceptance | Owner, roles and the accepted-risk shape |
| `cyberEssentialsReadiness.ts`, `evidencePack.ts` | 14-day evidence and the evidence pack section |
| `lookoutReports.ts`, `lookoutReportPdf.ts`, portfolio report | Report sections |
| `estatePriority.ts` (`CRITICALITY_MULTIPLIER`, `explainFactors`, `loadTargetContexts`), `monitored_targets` criticality and environment (067) | Phase 7 priority score and asset context |
| `scheduled_reports` (032), `scheduledReports.ts`, `scheduled-reports.yml` | Phase 7 scheduled reports |
| `ticket_links` (016), `ticketLinks.ts`, `ticketAutoClose.ts`, `findTicketIntegration()` | Phase 7 tickets |
| `sbomExport.ts` (CycloneDX 1.5 VEX analysis, #73) | Phase 7 VEX export |
| `audit.ts`, `toolKillSwitch.ts`, `workerSentry.ts`, `cleanup-retention.ts`, `rateLimit.ts`, `apiAuth.ts` | Platform plumbing |

## 17. Owner decisions

These are added by PR to the private repo's `docs/OWNER-TODO.md`. OT-74 is
already decided. Numbers
follow the open PR that adds OT-73. If another PR takes these numbers first,
renumber on merge.

- **OT-74 (closed 2026-12-12):** included in the plans, not a paid add-on,
  with the §14 split as written.
- **OT-75:** Who curates threats, and whether to promise a response time.
  Until then, the product shows measured time-to-alert only, with no
  promise.
- **OT-76:** The privacy notice and retention. The agent will collect .NET,
  JDK, IIS and CPU-feature facts. Confirm the §10.6 periods.
- **OT-77:** The terms for "Check it's fixed" and accepted risk. Confirm the
  recheck is covered by the existing exposure-profile traffic disclosure
  (Lookout terms §2, OT-43), and that accepted risk is recorded as the
  customer's decision.

The existing OT-70 and OT-71 (agent code signing and notarisation) and OT-72
(agent packaging) also gate phase 4's distribution, though not its merge.

## 18. Phased plan

There are eight PRs (phases 1 to 6, then 7a and 7b), each shippable behind
`THREAT_WATCH_ENABLED` and merged in order. Each runs the full gate (rule 1) as one build at a time (rule 5).

### Phase 1: catalogue and threat board (M)

- **Scope:** migration `threat_catalogue`; `src/lib/threatWatch/catalogue.ts`
  (zod rule schema and snapshot builder); KEV auto-seed in the
  emerging-threat run; admin Threats tab with editor, dry-run counts (the
  engine stubbed to E-68 matches until phase 2), publish and retire;
  `/dashboard/threats` board and a read-only detail page (summary, CVEs, KEV,
  EPSS, exploit-code signal, fix, sources, blog link); NemesIIS, IIS2Bleed
  and Java4Shell curated as the first published threats; feature flag and
  kill switch; audit `threat.*`.
- **Acceptance:** a new KEV entry appears as a draft within one run. A
  published threat shows on the board for every paid plan. Drafts are
  invisible to customers (RLS test). Publishing creates an immutable
  version. The e2e keyboard flow passes, and a manual axe check of the board
  and detail page finds no WCAG 2.2 AA issues. No new dependencies.
- **Depends on:** nothing new. Master's deploy is green again (§11).
- **Built (2026-12-14):**
  - Migration `090_threat_catalogue.sql`: `threats`, `threat_cves`,
    `threat_versions` (an UPDATE raises; unique per threat and version),
    `threat_match_rules`, `threat_safe_checks`, `threat_guidance`,
    `threat_sources`. Customers read published threats and their CVEs,
    versions, guidance and sources (children through the `SECURITY DEFINER`
    `threat_is_published()`); rules and safe checks are service role only;
    no client writes. `rls.db.test.ts` covers drafts staying invisible.
  - `src/lib/threatWatch/`: `catalogue.ts` (zod rule and draft schemas, which
    refuse any link to exploit code; publish checks; the frozen snapshot
    builder), `store.ts` (drafts, publish as the next immutable version with
    a compare-and-set on `current_version`, retire), `job.ts`, `board.ts`,
    `dryRun.ts` (counts from E-68's existing KEV matches until phase 2),
    `config.ts` (flag, kill switches), `starters.ts`.
  - The 6-hourly `check-emerging-threats.ts` run, when the flag is on,
    drafts a threat for each new KEV entry (with web-tech match rules when
    NVD has analysed the CVE), refreshes KEV, EPSS and the public
    exploit-code signal on catalogue CVEs, and adds the starter threats once.
    A failed step exits 1.
  - Admin Threats tab: kill switches (`threat_watch.board`,
    `threat_watch.kev_seed` in `tool_kill_switches`), drafts, published and
    retired lists, the editor, dry-run counts, publish with a change note,
    retire with a reason, version history. Audited `threat.drafted`,
    `threat.published`, `threat.updated`, `threat.retired`.
  - `/dashboard/threats` and `/dashboard/threats/[slug]`, `GET /api/threats`
    and `GET /api/threats/[slug]`: every paid plan through `planGate`
    ("basic"), session only; 404 while the flag is off, 503 `paused` while
    the board switch is off. The exploit-code signal shows yes or no only.
  - Starter threats: NemesIIS (CVE-2026-142748) and Java4Shell
    (CVE-2026-114938) are published as version 1, with facts checked against
    CISA KEV, NVD and the vendor advisories on 2026-12-14. IIS2Bleed
    (CVE-2026-145705) stays a **draft**: the name appears only in press
    coverage, not in KEV, NVD or Microsoft's advisory, so a curator decides
    whether to publish it.
  - Deviation: the admin routes and tab work while the flag is off, so the
    catalogue can be curated before customers see it. Customer pages, routes,
    the nav item and the job's catalogue step are off with the flag.
  - Not yet: blog links on the starters (no briefing slugs are set), the
    exposure engine (phase 2), and the manual axe check is recorded in the
    phase 1 PR, not automated (no axe dependency).

### Phase 2: exposure engine and "Am I affected?" (L)

- **Scope:** migrations `threat_exposures` and `threat_eval_jobs`;
  `evaluateThreat()`, `transitionExposure()` and
  `src/scripts/run-threat-watch.ts`; observations from web fingerprints,
  service versions, Kit Watch items and the existing agent software list;
  the per-asset table with evidence and confidence; owner summaries;
  watermark catch-up and staleness alert; bench fixtures for each rule
  source.
- **Acceptance:**
  - IIS seen with no version gives Possibly exposed (Medium or Low) with the
    reason in words.
  - A failed source gives Couldn't check and never closes a record.
  - Re-running the job changes nothing.
  - A skipped run is caught up by the next.
  - Board reads take under 200 ms at 500 assets.
- **Depends on:** phase 1; Kit Watch merged (for `kit:` observations,
  otherwise that source ships off).
- **Built (2026-12-14):**
  - Migration `092_threat_exposures.sql`: `threat_assets` (one row per
    website host, `host:port/proto` service, `device:<uuid>` or `kit:<uuid>`,
    with the compact `facts` last evaluated and their hash),
    `threat_exposures` (§4.2's columns plus `check_error`), append-only
    `threat_exposure_events` (an UPDATE raises), and `threat_owner_summaries`
    (per owner and threat: exposed, possibly, not_seen, error, fixed,
    check_failed). All four are read by the account and its team through
    the `SECURITY DEFINER` `caller_can_view_owner(owner)`; no client writes.
    Deleting an asset deletes its exposures.
  - Migration `093_threat_eval_jobs.sql`: `threat_eval_jobs` (kinds `owner`
    and `threat_version`, unique `job_key`, so a double enqueue collapses)
    and `threat_watch_runs` (the watermarks `engine`, `engine_full_sweep`,
    `emerging_threats`), both service role only. `claim_threat_eval_jobs(worker,
    limit)` claims with `FOR UPDATE SKIP LOCKED`, takes back a job left
    running for 30 minutes, and isn't executable by signed-in users or anon.
  - `src/lib/threatWatch/`: `assets.ts` and `observe.ts` (observations from
    the latest scan per host's fingerprint and web-app probes, nmap's open
    services, Kit Watch items and each device's latest agent inventory; a
    failed or stale source marks its assets, never drops them), `engine.ts`
    (`evaluateThreat(snapshot, assets)`, pure), `transitions.ts`
    (`transitionExposure(status, input)`, the whole §4.3 machine, people's
    edges included for phase 5), `reconcile.ts` (what to write, and the
    events), `queue.ts`, `watermark.ts`, `runner.ts`
    (`runThreatWatch()`, `evaluateOwner()`), `exposures.ts` (the summaries
    and the cursor-paginated per-asset page), `reasons.ts` (every reason in
    plain words), `retention.ts`, `scanAssess.ts` (`assessScanHost()`: one
    scan result against the published threats, pure, for a point-in-time view
    stored with a scan). `dryRun.ts` now runs the real engine over the stored
    assets.
  - `src/scripts/run-threat-watch.ts` (`npm run threats:watch`, `--dry-run`,
    `--skip-if-recent`) runs after the KEV check in `emerging-threats.yml` and
    hourly in `device-inventory-match.yml`, both only while the
    `THREAT_WATCH_ENABLED` variable is `true`. Each run queues the accounts
    whose scans finished, agents reported or kit changed since an hour before
    the last success (7 days on the first run), every newly published threat
    version, and once a day every account; it moves the watermark only when
    nothing failed. A failed job is retried by a later run, three times.
  - Catch-up: `emerging-threats.yml` has a backup cron line an hour after each
    main one, with `--skip-if-recent`. The KEV window is max(3 days, now −
    last success + 6 hours), capped at 30 days, from the `emerging_threats`
    watermark.
  - Staleness: the daily `db-size-guard.yml` emails `ALERT_EMAIL` and fails
    when the engine hasn't completed a run for 12 hours
    (`threat-watch-staleness.ts`); the admin Threats tab shows the same line
    and the last error.
  - `GET /api/threats/[slug]/exposures` (Pro and up, §14; session only; the
    board's flag and switch): one row per asset with the verdict, confidence
    and reason in words, the evidence, the status and the last failed check.
    The board and detail page show every paid plan its own counts, with the
    threats that affect it first; the detail page's "Am I affected?" table is
    Pro and up, and Basic sees a note pointing at the plans.
  - Starter rules: NemesIIS has presence rules (IIS or ASP.NET in a website's
    response, Microsoft IIS on a service): the patch level can't be seen from
    outside, so they give Possibly exposed, Medium with a version in the
    banner and Low without. Java4Shell and IIS2Bleed have no rules yet (they
    need phase 4's Java and HTTP.sys facts), and their pages say they can't
    be checked automatically yet.
  - Tests: one bench fixture or more per rule source
    (`bench/threatWatch/`, run by `npm run bench:test` and the unit gate); the
    run against an in-memory database (re-run is a no-op, a failed source is
    Couldn't check and closes nothing, a skipped run is caught up, a failed
    write is retried); `tests/db/threatWatch.db.test.ts` (RLS, the claim
    function, board and page reads under 200 ms at 500 assets, and the run
    end to end through PostgREST).
  - Deviations from §4 and §5:
    - `vulnerable_if`'s conditions all have to hold (AND). A rule may say
      `product_present: true`: presence only, so Possibly exposed at most.
    - A failed check on an Exposed or Possibly exposed record keeps the
      verdict and records `check_error` (shown as "Couldn't check: …, showing
      the last result we could confirm"); only a Not seen record becomes
      Couldn't check. Status never moves on an error.
    - A finished scan is evaluated by the next hourly run rather than queued
      by the scan worker (one place writes jobs; the window covers it).
    - Kit and device sources follow `KIT_WATCH_TIER` and `DEVICE_AGENT_TIER`.
    - A deleted kit item or revoked device takes its records with it.
    - The curator's dry run counts the assets the engine has stored, so an
      account it hasn't evaluated yet doesn't count.
    - Phase 4 contract: the agent sends `inventory.facts.{dotnet, java,
      http_sys, iis, cpu}` (`readDeviceFacts()` in `assets.ts`), and adds
      `facts` to `deviceAgent/inventorySchema.ts`, which drops unknown keys
      today. Until then rules that need them answer Couldn't check.
  - Not yet: alerts (phase 3, built), SLA timers and `due_at` (phase 5),
    people's status changes through the API (built in phase 3).

### Phase 2b: Threat Watch in the scan report (S)

- **Built** (E-84): §5.6. Each scan stores a point-in-time snapshot of the
  published threats its evidence matched, shown on the scan page, in the PDF
  and on the API and webhook. No migration and no new dependency.

### Phase 3: alerting, audit and API (M–L)

- **Scope:** migration `threat_alerting` (routes, ledger,
  `webhook_deliveries`, `webhooks.events`, `api_keys.scopes`); routing,
  dedupe, the Possibly → Exposed re-alert and escalation; the webhook delivery
  queue with backoff, a failed-delivery view and redeliver; SIEM events;
  `/api/v1/threats` endpoints with scopes; the audit vocabulary and CSV/JSON
  export; `docs/API.md`.
- **Acceptance:**
  - One alert per asset per verdict level.
  - An upgrade re-alerts.
  - A failed send retries and never duplicates.
  - Webhooks verify with the documented code and carry `hc-delivery-id`.
  - A key without `threats:read` gets `403`.
  - The export contains only the caller's account.
- **Depends on:** phase 2.
- **Built** (migration 094; all six acceptance points are tested):
  - Migration `094_threat_alerting.sql`: `threat_alert_routes` (one row per
    account, absent means the §8.2 defaults), the `threat_alerts` ledger
    (unique per account, threat, asset and verdict level, with
    `channels_sent`, `attempts`, `notified_at`, `gave_up_at` and the two
    escalation stamps), `webhooks.events`, `webhook_deliveries` (unique per
    webhook and event) with `claim_webhook_deliveries()` (SKIP LOCKED, a
    stuck delivery is reclaimed after 10 minutes, service role only),
    `api_keys.scopes`, `audit_logs.owner` and `threat_watch_runs.watermark_id`.
    The three new tables are read by their owner only, written by the service
    role. `tests/db/threatAlerting.db.test.ts` and `rls.db.test.ts` cover them.
  - Alerts (`src/lib/threatWatch/alerts.ts`, routing in `alertRouting.ts`)
    run after the engine in `npm run threats:watch`. They read the exposure
    events after an id watermark, keep the ledger, queue webhook and SIEM
    events, then send unsent rows grouped per account, threat and route: one
    message for several assets, and one digest per threat for Possibly
    exposed. A channel that delivered is recorded and never resent; a failed
    one is retried by the next run, given up after 5 attempts or 14 days
    (`threat_alert.failed`). A resolved exposure's rows are removed, so a
    reopen alerts again. `threat_exposures.first_alerted_at` is stamped.
    Escalation (§8.4) applies to the urgent route: still open and unassigned
    at `escalate_first_hours` (default 24) goes to the owner, team admins and
    the on-call integration; still open at `escalate_second_hours` (default
    168), again (`threat_alert.escalated`). Plan channels follow §14.
  - Routing UI: **Integrations → Threat Watch alerts** (account owner):
    route × channel, extra recipients from the team, escalation hours, and
    the audit export buttons. `GET /PUT /api/threats/alert-routes`.
  - Webhooks: per-webhook events (`threat.exposure.opened`, `.changed`,
    `.resolved`, Pro and up). Threat events are queued
    (`src/lib/webhookQueue.ts`) and sent by `webhook-deliveries.yml` every 10
    minutes (`npm run webhooks:deliver`) as well as after each engine run.
    That is the cron, not what GitHub delivers: 3 scheduled runs in the first
    42 hours or so, so retries, alerts and escalation can be hours late
    until a scheduler outside GitHub runs them (OT-87). Queue rules: backoff 1, 5, 30, 120 and 720 minutes, dead after the sixth failure
    (`webhook_delivery.dead`), redirects refused and the SSRF check on every
    attempt. Every webhook, `scan.completed` included, carries `hc-signature`,
    `hc-event`, `hc-event-id` and `hc-delivery-id`. **Integrations → Webhooks
    → Deliveries** lists the last 30 days with a failed-only filter and
    Redeliver (`webhook_delivery.redelivered`). Deliveries are deleted after
    30 days by the retention job.
  - SIEM: the three events go to the account's SIEM integration on Agency and
    up.
  - API: scopes (`src/lib/apiScopes.ts`) on every key, chosen at creation and
    editable; `/api/v1/threats`, `/{slug}`, `/{slug}/exposures` and
    `PATCH /{slug}/exposures/{id}` (§7.2), Agency and up, 600 an hour.
  - Audit: `threat_alert.sent`/`.failed`/`.escalated`,
    `threat_exposure.status_changed`/`.assigned`, `threat_alert_route.updated`,
    `webhook.events_changed`, `webhook_delivery.redelivered`/`.dead`,
    `api_key.scopes_changed`, `audit_log.exported`.
    `GET /api/account/audit-export` (CSV or JSON, at most 366 days) for the
    owner, or a team admin or auditor.
  - Kill switches `threat_watch.alerts` and `threat_watch.webhooks` on the
    admin Threats tab.
  - Deviations:
    - `audit_logs` gained an `owner` column: engine events have no actor, and
      the export filters on it. Rows from before 094 have none and aren't
      exported (no backfill).
    - A key without the scope gets `403 insufficient_scope`. The older
      `/api/v1` routes answered `401` until December 2026.
    - `PATCH /api/v1/threats/{slug}/exposures/{id}` (`threats:write`, opt-in)
      came forward from phase 5; risk acceptance stays in the dashboard.
    - Alert runs hold a 20-minute lease on the `alerts` run row, so the two
      workflows that run the engine never send the same alert twice.
    - The first run (no watermark) alerts on events from the last 7 days.
    - A delivery sent whose result couldn't be recorded is resent after 10
      minutes with the same `hc-event-id`; receivers deduplicate on it. A
      SIEM event can repeat in the same rare case (best effort, as today).
    - Weekly-email inclusion (Couldn't check for 48 hours or more, escalated
      items) moves to phase 5 with the weekly fix email.

### Phase 4: device-agent collectors (M)

- **Scope:** the Go collectors for .NET release, runtimes and security
  updates, Java runtimes, IIS and the `http.sys` version, and CPU features,
  plus VM detection; agent inventory `schema_version` 2 with per-collector
  `checked` flags; `inventorySchema.ts` caps; rule sources
  `agent_dotnet_update`, `agent_java_runtime`, `agent_http_sys` and
  `agent_cpu_feature`; migration `agent_device_facts` only if needed (§4.4).
- **Acceptance:**
  - A Windows fixture with the NemesIIS KB gives Not seen with fix evidence,
    and verifies an open record.
  - Without the KB, it gives Exposed (High).
  - A JDK in range with the CPU feature absent gives Possibly exposed
    (`condition_not_met_now`).
  - A collector failure gives Couldn't check.
  - Old agents (schema 1) keep working.
- **Depends on:** phase 2. Distribution of the signed binaries needs OT-70
  and OT-71, but the merge doesn't.
- **Built (2026-12-15):**
  - Agent (`agent/internal/collect/facts.go`, `cpu.go`): payload
    `schema_version` 2 adds `facts.{dotnet, java, http_sys, iis, cpu}`, each
    with its own `checked`. Windows: the .NET Framework release key and
    v3.5, the .NET updates (Windows Update history titles that name .NET,
    plus the legacy `HKLM\SOFTWARE\Microsoft\Updates` keys), IIS (the
    `W3SVC` service, version from `InetStp`) and the `http.sys` file
    version, each its own read-only PowerShell call. Every OS: .NET runtimes
    from the `dotnet/shared/<framework>/<version>` folders, Java runtimes from
    the `release` file in JAVA_HOME, PATH's `bin` folders, the registry
    (Windows) and the standard and bundled install folders (`jre`, `jbr`,
    app bundles), never running `java`; CPU features and VM detection. Off
    Windows, `dotnet`, `iis` and `http_sys` are a definite "none"
    (`checked: true`, empty). A failed collector leaves its block unchecked
    and records the error, so the rules that need it answer Couldn't check.
  - Server: `inventorySchema.ts` accepts schema 1 and 2 and caps every fact
    list (20 releases, 500 updates, 100 .NET runtimes, 100 Java runtimes, 64
    CPU features, 400-character paths). `readDeviceFacts()` pads Java
    versions to four parts (`javaVersion()`: "17.0.21" is 17.0.21.0, so it
    sits below a fix in 17.0.21.1; "1.8.0_392" becomes 1.8.0.392) and reads
    the VM flag. No new table: the facts live in
    `agent_inventories.inventory`, and the engine only ever reads each
    device's latest report, so migration `agent_device_facts` wasn't needed.
  - Starter rules (`starters.ts`, from Microsoft's Security Update Guide API,
    Red Hat's security data API and NVD, read 2026-12-14/15):
    - NemesIIS `agent-dotnet-kb` (`agent_dotnet_update`): Windows with IIS,
      .NET Framework 3.5 or 4.6.2–4.8.1, Exposed while none of Microsoft's
      twelve December KBs is installed, Not seen with fix evidence once one
      is (from Get-HotFix or the .NET update list). A Windows machine without
      IIS isn't applicable.
    - Java4Shell `agent-java-runtime` (`agent_java_runtime`): 17.0.6 up to
      17.0.21.1, 21 to 21.0.13.1, 25 to 25.0.5.1, 27 to 27.0.1.1, and the
      unsupported 18–20, 22–24 and 26; it requires avx512vbmi, avx512bw,
      avx512f and bmi2, so a CPU without them gives Possibly exposed
      (`condition_not_met_now`) and an unknown CPU Possibly exposed
      (`condition_unknown`).
    - IIS2Bleed `agent-http-sys-iis` and `agent-http-sys`
      (`agent_http_sys`): the `http.sys` file version below December's
      fixed build per Windows line, Exposed with IIS and Possibly exposed
      without it; the hotpatch KBs count as the fix. It stays a draft for a
      curator to confirm and publish.
  - `upgradeStarterRules()` (`job.ts`): production's starters were seeded by
    earlier releases, and the seeder only adds missing ones. While a stored
    starter's rules are still exactly a set an earlier release shipped
    (`StarterThreat.previousRules`), the catalogue job replaces them with the
    current set and republishes (a draft is only saved). A curator's own
    rules, a retired starter and a published one with unpublished edits are
    left alone (the last is reported in `startersHeld`).
  - Tests: `agent/internal/collect/facts_test.go` (each parser, the
    Windows, Linux and bundled Java searches, CPUID decoding with and without
    OS support, Hyper-V's root partition, every collector failure reading as
    unchecked) and the golden payloads, which `inventorySchema.test.ts`
    validates; `src/lib/threatWatch/deviceFacts.test.ts` runs each
    acceptance item through the real path (schema → stored inventory →
    `observeDevice` → the shipped starter rules → `planExposure`).
  - Deviations from §3.3:
    - CPU features come from CPUID on every x86-64 OS (not `/proc/cpuinfo`
      or `sysctl`), with XGETBV so a feature the OS hasn't enabled isn't
      reported. The agent can't know the published rules, so it keeps a
      fixed, code-reviewed list of 18 features rather than "only those named
      in published rules". An ARM machine reports none, with
      `virtual_machine: null`. A VM is CPUID's hypervisor bit, except
      Windows' own OS on Hyper-V (the root partition).
    - A facts block that doesn't validate is dropped (read as not sent:
      Couldn't check), never the whole report, so a bad collector can't stop
      a device's patch status.
    - If the Windows Update history can't be read, the whole `dotnet` block
      is unchecked: a short update list could otherwise read as Exposed or
      hide a fix.
    - .NET (Core) runtimes are collected and stored; no rule reads them yet
      (NemesIIS doesn't affect .NET 5 and later).
    - A device's facts reach the engine through the hourly run's window; the
      inventory route doesn't queue an owner job.
  - Limits, for curators: Microsoft supersedes cumulative updates monthly,
    so NemesIIS's `fixed_if` list needs each later update's KB, or a
    machine that skipped December's reads as Exposed. IIS2Bleed doesn't: a
    later update leaves `http.sys` at or above the fixed version. Oracle's
    alert page refused automated reads, so the Java fixed versions are Red
    Hat's and NVD's.
  - Corrected 2026-12-16, after the first run on a real PC: `http.sys` on
    Windows 11 26H2 (build 26300) still reports 26100, and that PC's later
    update (KB5143899) had replaced December's KB, so IIS2Bleed read a
    patched machine as Possibly exposed. Build 26100 now has two ranges, for
    Windows 11 (fixed at .10248) and Server 2025 (revisions from .32230 since
    January 2026, fixed at .34029). The same run missed two bundled Java
    runtimes in a user profile and answered Not seen; the agent now looks in
    home folders too, and sends their paths without the account name.
  - Old agents (schema 1) keep reporting as before. Their devices answer
    Couldn't check for the three starters until they run a schema 2 agent.

### Phase 5: fix tracker, "check it's fixed", checklist, timeline and reports (L)

- **Scope:** migration `threat_fix_tracker`; status changes, assignment,
  patched date, two-person risk acceptance and expiry; the "Check it's
  fixed" button on E-79's recheck path with the safe-check allowlist; the
  after-patch checklist; timeline and metrics; CE 14-day lines in
  `cyberEssentialsReadiness.ts`; sections in the evidence pack, the Lookout
  report and its PDF.
- **Acceptance:**
  - Every transition goes through `transitionExposure()`, and invalid ones
    answer 409.
  - Accepted risk never satisfies CE, and the UI says so.
  - The recheck uses only allowlisted, exposure-filtered checks (unit test).
  - Verified-fixed needs positive evidence.
  - Metrics match the event log.
  - The PDFs render without Chromium.
- **Depends on:** phases 2 and 3; E-79 merged (or ship the button disabled,
  the owner's choice).
- **Built** (migration 097; all six acceptance points are tested):
  - Migration `097_threat_fix_tracker.sql`: `threat_risk_acceptances` (one
    undecided request per exposure, 90 days at most),
    `threat_checklist_progress` (the step's wording is kept with the tick, so
    a reworded step isn't ticked) and `threat_rechecks` (one open per asset,
    unique per scan job). The account and its team read them; only the
    service role writes. `tests/db/threatFixTracker.db.test.ts` and
    `rls.db.test.ts` cover them.
  - Fix tracker (`src/lib/threatWatch/tracker.ts`, UI in
    `src/components/threatWatch/FixTracker.tsx`): opens from each row of "Am I
    affected?" with the status, who's fixing it, the patched date, the
    deadline, the risk, the checklist, the recheck and the history. Routes
    under `/api/threats/exposures/{id}` (`docs/API.md`), roles as §6.2, Pro
    and up on the plan of the account that owns the exposure. Team members
    reach an account's threats with `?account=`, from a picker on the board.
  - Every status change, by a person, the engine, an expiry or a recheck,
    goes through `transitionExposure()`; a refused move or a concurrent change
    is `409`. Moving to Patched stamps the date if none was given.
  - Risk (`riskAcceptance.ts`): request, approve, reject and expire, each
    audited. The approver is the owner or a team admin and never the
    requester; an account with no team types a confirmation and the row says
    `self_approved`. If the team can't be read, nobody can self-approve.
  - "Check it's fixed" (`safeChecks.ts`, `recheck.ts`): queues one scan job for
    the asset's site with the `exposure` profile and every tool off except
    those the asset's version probe needs. The worker looks the checks up
    again and filters them through the allowlist, so an edited row can't widen
    a scan. Only the engine's positive fix evidence gives Fixed; a failed or
    incomplete scan is Couldn't check. One per asset per hour and ten per
    account per hour, verified domains only, off with the
    `threat_watch.safe_checks` switch.
    If another scan of the site finishes first and didn't run the same
    checks, the answer is Couldn't check.
  - A recheck isn't the site's scan: it only reads versions (§5.5), doesn't
    count as the scheduled scan, isn't compared with other scans and changes
    no findings or score. It sends no emails, webhooks or pages. Its worker run has its own concurrency
    group, so it can't push out the nightly one.
  - What can't close an exposure: an error page (400 or above) or a service
    scan that found no open port at all. Both can still show a fixed version.
    The exposure stays open with a failed check, dated from when checks
    started failing. The scan report's section (§5.6) treats an error page the
    same way: Couldn't check, not "nothing matched".
  - A patch we can disprove: evidence collected after "I've patched it" that
    still shows it Exposed moves it back to In progress and removes the
    patched date, so a later confirmed fix can't be dated by it.
  - The engine only writes to an exposure that is as it read it. If someone
    changed it meanwhile, it leaves it and evaluates the account once more.
  - Deadlines: `due_at` is the account's SLA policy counted from when the
    exposure opened, tightened if the CVE joins KEV later. One that was only
    out of sight (No longer seen) for up to 30 days keeps its first opening
    date and deadline; after a confirmed fix, or longer, it starts again. The sweep
    (`sweep.ts`, in `npm run threats:watch`) stamps `sla_breached_at`, reopens
    expired risks and settles rechecks the worker didn't.
  - Timeline and metrics (`timeline.ts`): computed from the event log, on the
    threat page and in the reports, as measured history only (OT-75).
  - Cyber Essentials (`fixEvidence.ts`, `cyberEssentialsReadiness.ts`):
    critical, high and KEV threats feed "Security update management" on the
    assessment page and in the evidence pack. Open or accepted past 14 days
    fails the control; inside 14 days, possibly exposed, or patched but not
    confirmed makes it partial. An accepted risk is always a gap. The insurer
    patching answer follows the same rule. If the record can't be read, the
    control is at best partial and the insurer answer isn't evidenced, whatever
    was declared.
  - Reports (`fixReport.ts`): "Major threats and how they were fixed" in the
    evidence pack (the last year) and the Lookout report (its period), on the
    page, in HTML and in PDF, with no browser. If the record can't be read the
    section says so; with nothing to show it's left out. The Lookout analyst
    can also put a still-open threat in the report's fix list
    (`lookoutThreatItems.ts`).
  - Weekly fix email: threats still open after the second escalation come
    first; checks failing for 48 hours or more come last. Either is enough to
    send the email. `weekly-fix-email.yml` passes `THREAT_WATCH_ENABLED`.
  - Deviations:
    - E-79 (PR 333) hadn't merged, so rechecks have their own table and don't
      use its path. They share its approach, and its `skip_enqueue` input on
      `scheduled-scans.yml`, which a recheck of a network service needs for
      the port tools.
    - The allowlist holds two built-in version probes (website and network
      service) and no nuclei template, so there is no template to bench.
    - A device can't be asked to report early: the agent has no such channel,
      so the tracker says when its next report is due. Office kit is
      confirmed by updating its version in Kit Watch.
    - "Within 14 days" counts from the day we found it. Cyber Essentials
      counts from the vendor's release, and every place that shows it says so.
    - Extra audit actions: `threat_exposure.rechecked` (a recheck's result),
      `threat_checklist.item_reopened` (a step unticked).
  - Not built: the Agency portfolio view of the metrics (built in phase 6),
    and missed threat deadlines on `/dashboard/sla` and in its alerts.
  - Known gap: if an on-demand scan worker, which has no port tools, claims a
    network-service recheck first, it ends as Couldn't check. Asking again an
    hour later is the way round it.

### Phase 6: multi-client view for MSPs and Agency (M)

- **Scope:** `/dashboard/threats/portfolio`: every account the caller can
  view (`listViewableAccounts`), threat by client, with Exposed and overdue
  counts, drill-down to the client's threat page, a CSV export and a threat
  section in the Agency portfolio report. All access goes through
  `caller_can_view_owner()` and `callerCanView`, so P2-6 swaps the helper
  bodies without touching this view.
- **Acceptance:**
  - A team viewer sees clients read-only.
  - No cross-tenant leak (a db test with three accounts).
  - 50 clients load in under 1 s from the summaries.
  - Gated to the Agency tier.
- **Depends on:** phase 5. It works before P2-6 and is designed to carry
  over.
- **Built (2026-12-16):**
  - No migration: everything reads tables from phases 2 to 5.
  - `/dashboard/threats/portfolio`, linked from the board as "All clients" on
    Agency and Lookout Assured: each account's Exposed, Possibly exposed,
    Couldn't check and overdue counts, worst first; each threat with every
    account's answer; then alert and fix times. Every link opens the client's
    own threat page (`?account=`). The page changes nothing, and marks each
    client "Read only" or "Can make changes" from the caller's role there.
  - `portfolio.ts` loads it, `portfolioView.ts` (pure) holds the types, the
    words and the CSV. Who is listed comes only from `teamAccess.ts`
    (`readViewableAccounts()`, which `listViewableAccounts()` and
    `callerCanView()` use). `tests/db/threatPortfolio.db.test.ts`: three
    accounts with no leak, and 50 clients with 10,000 exposures in under a
    second through a real PostgREST.
  - Two plans count. The page needs Agency (`THREAT_PORTFOLIO_TIER`) on the
    caller's own account. Each client shows what its own plan includes:
    counts on every paid plan, overdue counts and fix times on Pro and up
    ("On Pro and above" below that). `planGates()` is `planGate()` for many
    accounts in two reads.
  - Nothing missing reads as zero: "Couldn't check", "Not checked yet", "On
    Pro and above" and "Not on a paid plan" take a number's place. Reads are
    batched and fail on their own. If the list of teams can't be read, the
    page says the clients are missing and the CSV is refused.
  - `GET /api/threats/portfolio` (`?format=csv`, 20 an hour, audited as
    `threat_portfolio.exported`, cells through `csvCell()`) and
    `GET /api/threats/portfolio/metrics`: session only, Agency.
  - Metrics (§3.6): per client and pooled, for threats open in the last year,
    from `loadThreatReports()` (`loadThreatReport()` for many accounts) and
    `poolMetrics()`. Fix times pool every asset; time to alert is the middle
    one over the threats. An account too large to read whole says Couldn't
    check, never an average of part of it.
  - Deviations:
    - No threat section in the Agency portfolio report. That report is
      white-labelled and client-ready, so an agency may send it to one
      client; a section listing every client by email and exposure would
      show each client the others. The page and the CSV stay inside the
      agency. A report across clients is phase 7b's, as an internal one.
    - Overdue isn't in the summaries, so it is counted live from
      `threat_exposures`, only for clients on Pro and up.
    - A threat can't take the name of a page under `/dashboard/threats`
      (`RESERVED_SLUGS`).
  - Not built: the filter bar, saved views and the cross-threat exposures
    page (phase 7a), and reports across clients (phase 7b).

### Phase 7a: views, filters, priority and bulk actions (M)

- **Scope:** migration `threat_views_reports` (saved views, asset context,
  `priority`, mitigations, `kind` on acceptances, report columns on
  `scheduled_reports`); the shared zod filter schema; `threatPriority()` and
  the engine writing `priority`; the cross-threat exposures page and
  `GET /api/v1/threats/exposures`; filter bar, sort, group, columns and saved
  views (with the starter views); tags, criticality and environment for
  devices and kit; bulk actions; the "What we can't see" panel; mitigations.
- **Acceptance:**
  - Every filter works on the page, in a saved view and through the API with
    the same results.
  - A personal view is invisible to teammates (RLS test).
  - The priority score and its words match `estatePriority.ts` for the same
    inputs.
  - A bulk action on 100 rows writes 100 audit rows, and "check it's fixed"
    refuses more than 25.
  - The filtered list loads in under 300 ms at 5,000 exposures.
  - The filter bar and bulk select work by keyboard and on a phone.
- **Depends on:** phases 3 and 5.
- **Built** (migration 101; all six acceptance points are tested, against
  real Postgres where the database decides):
  - Migration `101_threat_views_reports.sql`: `account_tags` (200 an account)
    and `asset_tags` (20 an asset), `saved_views`,
    `threat_exposure_mitigations`, `threat_exposures.priority` and
    `priority_reason`, and the columns phase 7b uses (§4.5). The account and
    its team read the tables and only the service role writes. A personal view
    is read by its maker alone, not even by the account owner.
    `tests/db/threatViews.db.test.ts` and `rls.db.test.ts` cover them.
  - One filter (`filters.ts`): the page, saved views and
    `GET /api/v1/threats/exposures` share one strict schema, where an unknown
    filter is refused rather than ignored, and one SQL function
    (`threat_exposure_matches()`) that decides what matches. A test runs every
    filter through all three and against a plain reading of the rows.
  - Priority (`priority.ts`, `priorityWrite.ts`): `estatePriority.ts`'s own
    factor builders, plus three that only lower a score: possibly exposed
    ×0.6, low confidence ×0.85, mitigated ×0.7. The engine writes it on every
    run. A changed risk, mitigation or asset detail rewrites it at once.
  - The exposures page (`/dashboard/threats/exposures`): filters, sort,
    grouping, columns, the five starter views and saved ones. The address bar
    always holds the list, so a link opens it. A link that can't be read shows
    everything and says so. Searching by name matches the start of it.
  - Tags, criticality and environment are set from a row's details, and tags
    in bulk. They're the asset's, so they show wherever it appears. Who may
    change them follows ASSET-REGISTER.md §10.2: a device's are the account
    owner's alone, though the team sees them.
  - Bulk actions (`bulk.ts`): assign, tag, ask to accept a risk (each still
    needs its approver) and "check it's fixed", at most 100 rows, 25 for a
    check. Each row goes through the single-row function, so it has its own
    audit row and its own answer, and the refused ones stay selected.
  - Mitigations (`mitigations.ts`): up to ten active on an exposure, with who
    and when, kept in the history once removed. The status, the deadline and
    the Cyber Essentials result don't change.
  - "What we can't see" (`coverage.ts`) on the board, Pro and up. A list that
    can't be read says so and is never shown as no gaps. A recheck doesn't
    count as a scan of the site.
  - "Fix this first" on the dashboard lists Exposed items among the findings,
    by the same score.
  - **The two status choices.** An open exposure with an active mitigation
    shows as **Mitigated**, because that is what the finding workflow calls the
    same situation. It is a label only: the stored status stays Open, the
    deadline still runs, and it counts as unresolved. In progress stays
    In progress with "Mitigation in place" under it, because someone working
    on the fix is the more useful fact. `risk_requested` sits in **Open**,
    marked "Risk acceptance waiting for approval": until someone approves it,
    the risk isn't accepted and the work isn't done.
  - Deviations:
    - Asset details are on the asset register (`assets`, migration 095), not
      new `threat_assets` columns, as ASSET-REGISTER.md §6.4 and §6.5 decided.
      They work whether or not `ASSET_REGISTER_ENABLED` is on. An asset the
      register hasn't reached yet is added when someone first edits or tags it.
    - Saved views are `saved_views` with a `scope`, not `threat_saved_views`.
    - `vex_justification`, `vex_detail` and the `not_affected` status are left
      to phase 7b, which uses them. `kind` on acceptances is here.
    - `priority_reason` is an extra column, so the words are stored with the
      score they explain.
    - An accepted risk ranks 0 until it ends.
    - The engine used to read one page of at most 1,000 rows for an account's
      assets and exposures. It now reads them all, which large accounts need.
    - Audit actions for assets use the register's names (`asset.tagged`,
      `asset.context_changed`), with the new `asset_tag.created` and `.deleted`.
  - Not built: grouping by client (phase 6's page covers clients), and tags on
    the asset register's own page.
- **Shared statuses:** scan findings gained statuses, comments and a board
  in E-81 ([`FINDING-WORKFLOW.md`](FINDING-WORKFLOW.md) §8). Phase 7's status
  filter, saved views and any board use that vocabulary and its columns
  through `THREAT_EXPOSURE_STATUS_ALIGNMENT` (`findingStatus.ts`) rather than
  a second set of labels. The two choices left for this phase are in the
  Built note above.

### Phase 7b: reports, tickets and "not affected" statements (M)

- **Scope:** the report builder and its sections; "run now" and scheduled
  Threat Watch reports on `scheduled_reports`; the one-page board summary
  PDF; trends; tickets from exposures (single and bulk) with automatic close
  and recheck-on-resolve; `not_affected` with CycloneDX justifications,
  approval and reopening; `GET /api/v1/threats/{slug}/vex`; `docs/API.md`.
- **Acceptance:**
  - A scheduled report arrives on time with only the saved view's rows.
  - The PDFs render without Chromium and pass the existing PDF tests'
    checks.
  - Verifying a fix closes its ticket; resolving a ticket queues a recheck.
  - A `not_affected` statement needs a second person (unless nobody else on
    the account could approve; the user decided this on 2026-12-18) and
    reopens on new Exposed evidence.
  - The VEX export validates against the CycloneDX 1.5 schema.
- **Depends on:** phase 7a; phase 6 for reports across clients.
- **Built (2026-12-17):**
  - Migration 103: `not_affected` joins the exposure statuses; the statement
    (`vex_justification`, `vex_detail`) is stored on the request and, once
    approved, on the exposure; `ticket_links` gains `exposure_id` (cascades
    with the exposure) and `resolved_seen_at`; `scheduled_reports` gains
    `created_by` (ON DELETE SET NULL) and the `threat_portfolio` kind.
    `threat_risk_approved_expires` (097)
    now asks for an end date only on an accepted risk, since a statement has
    none. `tests/db/threatNotAffected.db.test.ts` covers the checks and that a
    deleted login or view leaves the report waiting rather than blocking.
  - **"Not affected" statements** (`riskAcceptance.ts`, the fix tracker's
    "Mark not affected"). A request is `threat_risk_acceptances.kind =
    'not_affected'` and reuses the `risk_requested` status. The owner or a
    team admin asks; someone else approves. **When nobody else on the account
    could approve** (no team admin, read from the team at approval time;
    `noOtherApprover()`), whoever asked approves it themselves, with no typed
    confirmation. The audit entry carries `self_approved: true`, the tracker
    shows "self-approved", and the VEX export adds a note to `detail`
    (CycloneDX 1.5 has no approver field). An approval given that way stays
    valid when an admin joins; new statements then need the admin. It reopens
    only when a run sees the asset Exposed with changed evidence
    (`evidenceChanged`), and gets a new deadline. `SETTLED_STATUSES` (closed
    plus `not_affected`) replaces `CLOSED_STATUSES` wherever "no work left"
    was meant; retention still deletes only closed rows. It is never counted
    as fixed: fix rates, evidence, trends, VEX and reports count it on its own.
  - **Justifications**: the five CISA/OpenVEX names are stored, because they
    describe the asset rather than the code, and each is mapped to CycloneDX
    1.5's list on export (`vexJustifications.ts`), the original kept as a
    property. The plan said "CycloneDX justifications"; this keeps both.
  - **Tickets** (`threatTickets.ts`): from the fix tracker or in bulk (50 at a
    time), through `findTicketIntegration()` and the existing Jira/Linear
    clients, on the `ticket_links` ledger (`check_id = threat_watch.<slug>`,
    `target_host` the asset key). A verified fix closes the ticket with a
    comment when the integration's auto-close is on. A ticket resolved in the
    tracker asks for a recheck (`requestRecheck`, `source: "ticket_resolved"`,
    phase 5's limits and allowlist): resolving a ticket never marks anything
    fixed. The poll runs at the end of the Threat Watch job (50 open tickets
    per account per run), not in the scan ticket sync, and retries closing a
    ticket whose close failed. A recheck refused for the hourly limit or a
    busy asset waits for the next run.
  - **VEX**: `GET /api/v1/threats/{slug}/vex` (Agency, `threats:read`), one
    entry per CVE per asset, validated in tests against the vendored
    CycloneDX 1.5 schema (`tests/fixtures/cyclonedx-1.5/`, SHA-256 in its
    README) with ajv. `not_affected` only for an approved statement,
    `resolved` only for a verified fix, Couldn't check is `in_triage`.
  - **Reports** (`reportBuilder.ts`, `/dashboard/threats/report`, linked from
    the board as "Reports"): run now as PDF, CSV or JSON
    (`GET /api/threats/report`, 20 an hour), or by email on a schedule. The
    PDF is drawn by `htmlPdf.ts`, so it needs no browser, and the one-page
    board summary is tested to stay one page at 400 rows. A report reads at
    most 1,000 rows, counts the rest and says so; each list in the PDF prints
    150 and points to the CSV. Every part that couldn't be read says
    "Couldn't check" in its place, never zero.
  - **Scheduled reports** are `scheduled_reports` rows with `kind =
    'threat_watch'`, sent by the existing scheduled-reports job
    (`threatReportSchedule.ts`). Each needs a saved view, which is read as
    whoever chose it while they are still on the account; a deleted view
    leaves it waiting for another, never widened to everything. The plan,
    the Threat Watch switch and the recipients are checked again at each
    send. **Recipients are the account owner and its team only** (the user's
    decision): anyone else is refused on setup and skipped at send. The scan
    report API now touches only `kind = 'scan'` rows, and a Threat Watch PDF
    never makes the job install Chromium. The job runs on GitHub's schedule,
    so the page promises "the first run after it falls due", not a time
    (OT-87).
  - **Trends** (`trends.ts`, on the board and the reports page): by month,
    how many opened and how many were settled without a fix, the share of confirmed fixes made within their deadline, the median time to
    fix and how many exposures were open and Exposed at the month's end,
    replayed from `threat_exposure_events`. A report whose view was cut at
    its row limit has no trends rather than partial ones.
  - **The internal all-clients report** (`portfolioReport.ts`; the user's
    decision): `?format=pdf` on the portfolio route, and by email as
    `scheduled_reports` kind `threat_portfolio` (migration 103 adds it), Agency
    only. It is kept apart from the client-ready report: its own module,
    route, file name (`internal-...`) and kind, no white-label branding, and
    "Internal: lists all your clients, not for sending to a client" on every
    page (`renderHtmlPdf`'s new `pageBanner`) and in the email. Recipients are
    the account's own people; the plan, the Threat Watch switch, the clients
    the account can see that day and the recipients are checked at every
    send. A list of clients that can't be read fails the send and leaves it
    due.

**Order and size:** 1 (M) → 2 (L) → 3 (M–L) → 4 (M) → 5 (L) → 6 (M) →
7a (M) → 7b (M). Phase 4 can run after phase 2 in parallel with phase 3, if
the owner wants device answers sooner, because the two touch different
files. Phase 7a can run in parallel with phase 6 for the same reason.

**Early intake from vendor advisories** (E-83): drafting threats from
Microsoft's Security Update Guide, Oracle's security advisories and NCSC
alerts before CISA lists them, plus a watchdog for the job's cadence. It is
separate from the phases and touches only the catalogue job. See §20.

## 19. Not in scope

- Any active exploitation, payload, proof-of-exploit or "try the attack"
  feature, on any plan (Exploit is a separate, unlaunched product).
- Threat intel beyond KEV, EPSS, NVD, OSV, the vendor advisory and the
  Exploit-DB and PoC presence signal.
- Automatic patching or remote actions on devices. The agent only reads.
- Changing the existing E-68 alerts, which keep running for every KEV entry.

## 20. Early intake from vendor advisories (E-83)

### 20.1 Why

KEV lists a CVE once CISA has evidence of exploitation, which is often days
after the vendor's advisory and the press. NemesIIS (CVE-2026-142748) was in
Microsoft's December update guide as "Exploited: Yes" before KEV added it on
9 December, and NCSC published an alert the same day. IIS2Bleed was in the
press but in neither KEV nor NVD. The goal: a critical vulnerability in the
vendor's own feed becomes a **draft** for a curator within one run, not only
once KEV lists it.

Nothing here publishes. Drafts never reach the board or any customer (§4.1).
Only a curator publishes, and `publishProblems()` still requires a summary, a
fix and a source first.

### 20.2 Sources

All three are machine-readable and need no account or key. Each was read on
2026-12-14, and the test fixtures are trimmed copies of those reads.

| Feed | What we read | Size per run | Notes |
|---|---|---|---|
| Microsoft (MSRC) | `GET https://api.msrc.microsoft.com/cvrf/v3.0/updates` (the list of monthly documents), then `GET …/cvrf/v3.0/cvrf/{YYYY-Mon}` with `Accept: application/json` for each month the window touches | 56 KB list, then one or two documents of about 22 MB | An out-of-band release is added to its month's document as a revision, so the month document is complete. CVRF is one request a month; MSRC's CSAF is one file per CVE, with the same fields. A month that isn't in the list yet (before its first release) is skipped, not an error |
| Oracle | The security-alerts RSS (`https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml`), then, for each advisory in the window, its page on `www.oracle.com/security-alerts/`, which links its CSAF 2.0 file (`https://www.oracle.com/docs/tech/security-alerts/<id>csaf.json`) | 44 KB RSS, then a page and a CSAF file (up to 5 MB) per new advisory | Oracle publishes no `/.well-known/csaf/provider-metadata.json` (404 on 2026-12-14), so the RSS and the advisory page are the discovery path. Monthly Critical Security Patch Updates, plus out-of-band Security Alerts |
| NCSC | `https://www.ncsc.gov.uk/api/1/services/v1/news-rss-feed.xml` | 13 KB | NCSC publishes its vulnerability alerts as news items (NemesIIS: "Active exploitation of vulnerability affecting Microsoft .NET Framework ASP.NET", 9 December). The blog, guidance and report feeds carry none |

The **window** is the last 14 days: the latest revision date for MSRC, and
the item's publication date for Oracle and NCSC. A gap of several days
between runs therefore loses nothing. Each download that times out or meets a
busy server is tried three times before the run counts it as failed
(`withRetries`), and so is CISA's list (`loadKevForJob`). And a Microsoft CVE whose status turns
to "Exploited: Yes" in a later revision qualifies on that revision.

### 20.3 What becomes a draft

The rule is "critical, or high where the vendor says exploitation is
detected or more likely", applied so the drafts stay close to KEV's own
volume (about 15 to 20 a month). Counts below are from the recorded feeds.

**Microsoft**, per CVE:

1. Skipped when MSRC says *Customer Action Required: No*. These are cloud
   services Microsoft fixed itself (Azure, Exchange Online, Copilot).
2. Drafted when exploited: *Exploited: Yes* or *Exploitation Detected*, at any
   severity and from any assigning CNA.
3. Otherwise only CVEs that Microsoft itself assigned. MSRC republishes
   hundreds of Linux, Chromium and other third-party CVEs a month for Azure
   Linux and Edge.
4. Drafted when critical: CVSS 3.x base score 9.0 or more, over the network,
   with no privileges or user interaction (`AV:N`, `PR:N`, `UI:N`).
5. Drafted when high and likely: CVSS 7.0 or more, over the network (`AV:N`),
   and *Exploitation More Likely*.

That gives 23 drafts for November 2026 and 22 for December to the 14th. Two
other rules were tried and rejected. Microsoft's own "Critical" label alone
marks 108 CVEs a month. A literal "Critical, or Important where exploitation
is more likely" gives 117 to 132. Either would bury the few that matter.

**Oracle**, per CVE. Oracle's CSAF has no exploitation status, so:

- **Security Alert** (out of band): every CVE scoring 7.0 or more. Oracle
  issues these only for urgent cases, often already exploited.
- **Patch update**: only a CVSS 10.0, network, no privileges, no user
  interaction (6 in October 2026 and 6 in November). A monthly update lists
  31 to 45 such CVEs at 9.8 or more, mostly in enterprise suites. The rest
  still become KEV drafts if CISA lists them.

**NCSC**, per item. An item is a vulnerability alert when its title or
summary speaks of a vulnerability, exploitation or a security issue, or
starts "Alert:". Other news is ignored. An alert gives one draft per CVE it
names. An alert that names no CVE becomes one draft without a CVE, keyed by
its NCSC link. That is the IIS2Bleed case: named in public before a CVE was.
The severity is critical when the alert says critical, and high otherwise.

**Cap.** At most 25 new drafts per feed per run, most important first:
exploited, then by score. The run log says how many wait. They are drafted on
the next run, because the window and the dedupe make every run converge.

**Tunable.** The thresholds are constants in one file
(`src/lib/threatWatch/advisoryFeeds.ts`). The owner can tighten or loosen
them after seeing the first month of drafts (OT-87).

### 20.4 The draft

| Field | Value |
|---|---|
| `origin` | `advisory_auto`. Migration `096_threat_advisory_origin.sql` widens the CHECK (092 to 095 are taken by phases 2 and 3 and the asset register) |
| `slug` | `adv-<cve>` (for example `adv-cve-2026-142748`), or `ncsc-<last part of the NCSC link>` for an alert without a CVE |
| `name` | The vendor's title, as plain text (markup and control characters removed, 120 characters at most) |
| `severity` | `critical` for a score of 9.0 or more (or Microsoft "Critical" and exploited, or an NCSC alert that says critical); otherwise `high` |
| `affected_text` | The product name from the feed, then "(from the vendor advisory; check it for affected versions)" |
| `disclosed_at` | The vendor's publication date |
| `summary`, `fix_text` | Left empty for the curator. Publishing refuses until they are written |
| `threat_cves` | One row per CVE. KEV, EPSS and exploit-code fields are filled by the existing intel refresh (§4.1) |
| `threat_sources` | One row: kind `vendor` (Microsoft, Oracle) or `ncsc`, the advisory link and title, retrieved today |
| `threat_match_rules` | None. Vendor feeds name products, not CPE ranges. NVD-derived rules arrive with a KEV listing (§20.5) or from the curator |

Each draft is audited as `threat.drafted` with
`{ source: "vendor-advisories", feed, signal, cves }`.

The admin Threats tab lists advisory drafts with the KEV drafts, marked
"auto (advisory)". The sources in the editor show which feed it came from.

### 20.5 Dedupe and KEV enrichment

- **By CVE, across the whole catalogue.** A CVE already in any threat, of any
  origin or status, gets no new draft. If that threat is still an auto-draft
  (`kev_auto` or `advisory_auto`) and has no source from this feed yet, the
  feed's source is added to it. Microsoft and NCSC naming the same CVE in one
  run gives one draft with two sources.
- **A later KEV listing enriches the same draft.** `seedKevDrafts()` already
  skips a CVE that is in the catalogue. For an `advisory_auto` draft it now
  also adds the CISA source and, once, the NVD-derived web rules, as it does
  for a KEV draft created before NVD analysed the CVE. The intel refresh sets
  `kev_date_added` and the ransomware flag on every catalogue CVE as before.
  There is never a second draft, and the severity is left to the curator.
- **Overlapping runs.** The slug is unique and the insert ignores
  duplicates, so two runs can't both draft the same CVE.
- **Limit.** A draft without a CVE (NCSC) can't be joined automatically to a
  later CVE draft. The curator merges them by retiring one.

### 20.6 Feed text is untrusted

- We store only what we have checked: CVE ids (matched against `CVE_ID_RE`),
  numbers, dates, and short titles and product names as plain text. KB
  numbers, build numbers, CWE ids and CVSS vectors (§20.10) must match their
  own patterns, or they are dropped. We never
  store vendor descriptions or FAQ text. MSRC's FAQ answers include "How
  could an attacker exploit this vulnerability?".
- **Links.** We build MSRC's link ourselves
  (`https://msrc.microsoft.com/update-guide/vulnerability/<CVE>`). An Oracle or
  NCSC link is kept only when it is `https://` on the vendor's own host
  (`www.oracle.com` under `/security-alerts/`, `www.ncsc.gov.uk`). It must also
  pass `isExploitLink()`; the draft schema refuses exploit links in any case.
  The Oracle CSAF link found on an advisory page must match
  `https://www.oracle.com/docs/tech/security-alerts/<name>csaf.json`, or it
  isn't fetched.
- **XML.** XML is parsed with `fast-xml-parser`, already a dependency, with
  entity expansion off. A document that declares a DOCTYPE or an entity is
  refused before parsing. Nothing read from a feed is evaluated.
- **Size and time.** Each body has a size cap (MSRC documents 64 MB, an
  Oracle CSAF file 16 MB, pages and RSS 4 MB) and a timeout.
- **Logs.** Feed text goes to the Actions log only after newlines and `::`
  are removed, so a title can't issue a workflow command.

### 20.7 Failure handling

- Each feed is read on its own. A network error, a non-200 answer, a body
  that won't parse, or a missing expected structure is an **error** in the
  run summary (for example "MSRC: could not read December 2026: HTTP 503"),
  and the step exits 1. It is never "nothing new" (rule 7). The other feeds
  carry on.
- A readable feed with nothing that qualifies is "0 new", which is fine.
- An Oracle advisory page with no CSAF link is an error for that advisory.
- Before migration 096, the insert fails its CHECK (23514). The run says
  "migration 096 is not applied" and does nothing, like the other consumers.
- **Switches.** The intake is off while `THREAT_WATCH_ENABLED` isn't `true`.
  It also stops when the admin kill switch `threat_watch.advisory_seed` is
  off, which is separate from `threat_watch.kev_seed`.
- It runs as its own step, `npm run threats:advisories`, in
  `emerging-threats.yml`, after the KEV check and even when the KEV check
  failed. A failure in one never hides the other.

### 20.8 Cadence: what GitHub actually runs

`emerging-threats.yml` is scheduled every 6 hours. Between 2026-12-08 and
2026-12-14 it ran 1 or 2 times a day, 6 to 17 hours apart. The same holds
for every scheduled workflow in the repository, whatever its cron:

| Workflow | Cron | Scheduled runs a day, 8–14 Dec |
|---|---|---|
| `uptime.yml` | every 10 minutes | 1–2 |
| `scheduled-reports.yml` | hourly | 1–2 |
| `publish-scheduled-posts.yml` | hourly | 1–2 |
| `device-inventory-match.yml` | hourly | 1–2 |
| `easm-discovery.yml` | every 6 hours | 1–2 |
| `emerging-threats.yml` | every 6 hours | 1–2 |

So the limit is in how GitHub delivers `schedule` events to this
repository. It isn't specific to this workflow. More cron lines, such as
phase 2's backup line (§10.3), add a chance to run but don't set the
frequency. Runs started by any other event (push,
`workflow_dispatch`, `workflow_run`) are not affected. E-79 already relies on
this when it dispatches `scheduled-scans.yml`.

**Built: a schedule watchdog** (`.github/workflows/schedule-watchdog.yml`).

- **When it runs.** It runs when any other scheduled workflow completes
  (`workflow_run`), and on its own cron. Until 27 December 2026 it was six of
  them: Uptime, Uptime sync, Phishing awareness jobs, Scheduled Reports, Publish
  scheduled blog posts and Device Inventory Match.
- **What it does.** Each time, it looks at the newest `schedule` or
  `workflow_dispatch` run of `emerging-threats.yml`. A cancelled or skipped
  run doesn't count. If none started in the last 3 hours, it dispatches one.
- **Expected effect.** Each of the first six workflows arrives about twice a day,
  at its own times. That should give the job several more chances a day.
  This is to be measured, not promised: OT-87 asks the owner to count a
  week's runs after merge.
- **Cost and limits.** The watchdog reads run history and dispatches. It has
  no secrets, only `actions: write`, and doesn't check out code. It ignores
  runs from pull requests, which also keeps a forked PR from waking it. It
  adds a short run to the Actions list each time it wakes.
- **Concurrency.** `emerging-threats.yml` keeps its concurrency group, so a
  dispatched run waits behind one that is still running. E-79's dispatch of
  the scan worker is unchanged.

**Since built: the job clock** (`docs/WORKFLOWS.md`), which starts this job at its
own cron times once the owner turns it on. It replaces the recommendation below;
the watchdog stays as the fallback.

**Recommended at the time (owner, OT-87).** Use a scheduler outside GitHub. The
simplest is a schedule-triggered Azure Container Apps Job running
`threats:check` and `threats:advisories`, alongside the scan-worker job once
`scan-workers.tf` is applied. That removes the dependency on GitHub's
`schedule` delivery for this job. The uptime monitor has the same problem:
it runs about twice a day, not every 10 minutes, which its own header
comment half-expects ("a backstop, not the primary pager").

### 20.9 Tests

The fixtures are recorded feed extracts, trimmed from the 2026-12-14 reads,
under `src/lib/threatWatch/__fixtures__/advisories/`.

- **MSRC.** An extract of the December CVRF document. It includes NemesIIS
  (exploited) and the IIS remote-code-execution CVE (exploitation detected).
  It also has one each of: a cloud CVE with "no customer action"; a Linux and
  a Chromium CVE; a 9.8 remote, unauthenticated "less likely" CVE; a 7.5
  network "more likely" CVE; a local 7.8 "more likely" privilege escalation;
  and an out-of-window entry.
- **Oracle.** Extracts of the RSS, an advisory page, a patch-update CSAF and a
  Security Alert CSAF.
- **NCSC.** An extract of the news RSS: the NemesIIS alert, a vulnerability
  alert without a CVE, and ordinary news.

Unit tests cover:

- every filter rule above, with the expected draft or no draft;
- the window;
- the cap;
- sanitising titles and links, refusing off-host and exploit links, and
  refusing a DOCTYPE;
- each failure mode reported as an error;
- dedupe against the catalogue and within a run;
- the details kept for the curator (§20.10), and that no vendor prose or link
  is among them;
- adding a source to an existing auto-draft;
- KEV enrichment of an advisory draft;
- the dry run, the kill switch and "migration pending".

### 20.10 What the advisories say, for the curator

The draft holds a name, a severity and a link. To decide which drafts matter,
the curator also needs the score, whether it is exploited, which versions are
affected and which update fixes it. The job already reads these, so it keeps
them.

**Storage: `threat_advisory_facts` (migration 102).** One row per CVE and feed,
so the curator can see when two sources disagree.

| Field | Microsoft | Oracle | NCSC |
|---|---|---|---|
| `signal` (why it was picked, §20.3) | ✓ | ✓ | ✓ |
| `score`, `vector` | ✓ | ✓ | – |
| `exploited` | ✓ | – | from the alert's wording |
| `exploitability`, `publicly_disclosed` | ✓ | – | – |
| `cwes` | ✓ | when given | – |
| `affected` (at most 80), `affected_total` | ✓ | ✓, with versions | – |
| `fixes` (at most 40): KB, fixed build, restart, products | when given | – | – |
| `disclosed_at`, `revised_at`, `retrieved_at` | ✓ | ✓ | ✓ |

- **Service role only.** It isn't a set of columns on `threat_cves`, because
  signed-in users can read that table's rows for published threats and RLS
  can't hide a column. Nothing here is part of a published snapshot, the
  customer API or the board.
- **Refreshed on every run** for every CVE that still qualifies, whatever the
  state of its threat. So drafts made before migration 102 are filled in by
  the next run, and a vendor's revision is picked up. Once an advisory leaves
  the 14-day window, its row stays as last read.
- **Failures.** Before migration 102 the job still drafts, and says the details
  weren't stored. Any other failed write is an error in the run. In the admin
  tab a failed read is shown as one, never as "no details".
- **Not stored:** vendor descriptions, FAQ answers, Oracle's patch links (they
  need a support login) and any link other than the advisory's.

**In the admin Threats tab:**

- the list shows each threat's sources (Microsoft, Oracle, NCSC, CISA…), its
  highest vendor score and an "Exploited" mark. The mark means CISA lists it,
  or a vendor or the NCSC says it is exploited;
- the list can be filtered by name or CVE, source and "exploited only", and
  sorted by score;
- the editor shows what each advisory says. It points out differing scores,
  exploitation reported by one source and not another, and a Microsoft entry
  that lists no update.

**What customers see is a separate decision.** Nothing changes for them here.
Showing a score, versions, KB numbers or "restart needed" on the board would
need new fields in the draft that a curator confirms before publishing.

### 20.11 Other makers, through NVD

Cisco, Fortinet, Palo Alto Networks, SonicWall and most other makers publish
their own advisories, but the terms on the sites we checked bar automated
reading or commercial reuse. The makers also give the same facts to the CVE
programme, and NVD republishes them for services to use. So `nvdFeed.ts` reads
NVD, asking for one maker at a time by its CVE source id (`NVD_VENDORS`: 34
makers and three sources for WordPress plugins).

- **What qualifies:** CISA's assessment says it is being exploited, or CVSS 9.0
  or more over the network with no sign-in and no click.
- **What is kept:** product, versions, fixed versions, score, weakness and the
  maker's advisory address. NVD's descriptions are not stored.
- **Drafts:** one per maker's advisory, so an Apple update that fixes 30 flaws
  is one draft. A plugin's flaw is listed but drafted only if exploited.
- **A maker with one page for all its advisories** (JetBrains, ConnectWise) has no
  `hosts`, so its entries link NVD. Otherwise only its first flaw would be drafted.
- **Left out:** GitLab, because it also reports flaws in other people's products
  under the same source id, and they would be named as GitLab's.
- **Limits:** NVD asks for six seconds between requests, which the job keeps to
  with or without `NVD_API_KEY`. Each maker is tried three times. One that still
  fails is reported, and the others are stored.
- **Notice:** NVD asks services to show "This product uses data from the NVD API
  but is not endorsed or certified by the NVD." It is on `/threats`, on each
  entry that uses NVD, and in the JSON download (`nvdNotice.ts`).
- **A source id that NVD no longer lists** fails the run, so a maker can't go
  quiet unnoticed.

## 21. Software parts lists

`/dashboard/threats/software` (Pro and up) takes a supplier's or a build's SBOM
and says which parts have known flaws, which of those are being exploited, and
the version that fixes them.

- **Reading the file** (`softwareListParse.ts`): CycloneDX or SPDX 2 in JSON, in
  the browser. Only each part's registry, name and version are sent and stored.
  The file, its authors and its own list of flaws never leave the device.
- **What can be checked:** parts with a package URL and a version, from npm,
  PyPI, Packagist, Go, Maven, RubyGems, crates.io and NuGet. The rest are counted
  by reason on the page, so a short list of flaws is never mistaken for a full
  check. Up to 2,000 parts a list and 10 lists an account,
  or 50 on the Agency plan.
- **Checking** (`softwareLists.ts`): OSV.dev for each exact version, then CISA's
  exploited list. A failed check keeps the last good result and says it is old.
  With no earlier result, the page says it hasn't been checked.
- **Again each day:** `run-threat-watch.ts` rechecks each list about once a day,
  and stops after three failures in a run.
- **Alert:** when a daily check finds a flaw on CISA's exploited list that the
  owner hasn't seen on the page or been told about, they get one email, and Slack
  or Teams if connected (`software_flaws`, which has its own switch). If nothing
  can be delivered it is tried again at the next check. Other new flaws show on
  the page only.
- **From a build:** `POST /api/v1/software-lists`, or `mode: parts-list` in the
  packaged Action, replaces the list of the same name. The whole file is sent and
  read by the server, which keeps the same three things. It needs the
  `software:write` scope (migration 183), which no key has until someone chooses
  it: `threats:write` keys were given out to change exposures, not to replace
  lists. Both ways in share `saveSoftwareList`, with one difference. A page
  upload marks exploited flaws as seen, because the owner is looking at them. A
  build's upload alerts straight away, and can't leave it for the daily check:
  each upload resets `checked_at`, so a list sent every day would never be due.
  `told_flaws` is kept when a build replaces a list, so nobody is told twice.
- **"Doesn't affect us"** (`softwareFlawStatements.ts`, migration 186): the owner,
  or a team admin or developer, can set aside one flaw in one part, with one of the five VEX reasons, how they
  know, and a review date up to a year away. It covers that exact version only and
  survives the list being replaced. It never reads as fixed, and the flaw counts
  again after the review date, or if it is found on CISA's exploited list and
  wasn't when it was set aside. **It never stops an alert:** `told_flaws` ignores
  it. Nothing is sent when a review date passes: the page says so. Up to 500 in a
  list; past that, room is made from parts the list no longer has.
- **In reports** (`softwareSection.ts`): an optional section of a Threat Watch
  report, off unless chosen, with what counts and what was set aside and why. It
  has the lists its maker can see. A scheduled report is read as whoever set it
  up, so choose its recipients with that in mind. In the PDF and the JSON, not
  the CSV.
- **For a team** (`?account=`, `threatAccountAccess`): any role reads the lists;
  admins and developers change them, under their own name in the activity log.
  The owner still gets the alert when a teammate uploads or checks a list,
  because the owner isn't the one looking at it (`tellOwnerNow`).
- **For a client** (`softwareListClients.ts`, migration 190, Agency plan): a list
  can be kept for one of the account's clients. It is a label, like a site's: the
  client gets no access. Auditors and members never get such a list, or a
  client's name, because a client may hold one of those roles. Deleting the
  client keeps the list, for nobody, and the page says the team can then see it.
  The Clients page counts each client's lists, and the handover has them as a
  spreadsheet. An archived client's lists are still checked until deleted.
- **Not built:** a client on lists sent through the API (choose it once on the
  page; it stays when a build replaces the list), SPDX 3, XML, and Linux distribution packages.
- **A match is not proof.** It says the part's version has a published flaw, not
  that the software uses the part in a way that can be attacked.

## 22. Deadlines, notes, fuller reports and test results

- **Deadline messages** (`deadlines.ts`, migration 197): one message three days
  before a fix deadline, one when it has passed, and one a week before an
  accepted risk ends. One message per account and run, however many assets it
  covers. Each date is told once per stage, and a date that moves is told again.
  A deadline missed more than a week ago isn't sent, so switching this on brings
  no backlog. If a send reaches nobody, the next run tries again.
- **Notes** (`notes.ts`, migration 198): the owner, a team admin or a developer
  can write on an exposure, and anyone on the account can read. Only its author
  can delete a note. A note changes nothing else.
- **What a report says** (`reportFacts.ts`): each exposure's CVEs, how sure we
  are, why, where the threat's facts came from and when it was checked. The PDF
  ends with how we worked it out and the limits. The one-page board summary has a
  short version.
- **Test results** (`src/lib/engagementThreats.ts`, migration 196): when a
  penetration test confirmed the same CVE on the same system, the fix tracker
  shows what it found, to the account's owner only. It never moves the status:
  only a check's evidence does. When the two disagree, the page says so. Threat
  Watch never starts a test. Exploit isn't launched, so nobody sees this yet.
