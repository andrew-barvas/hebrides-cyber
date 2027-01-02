# Products

What each Hebrides Cyber product is, who it is for, what it costs and what
is built. Checked against `master` on 2026-11-20; the status table, Lookout
and phishing sections were corrected on 2026-12-18. Launch status and the
owner's open items are kept in the private docs repo (`PRIVATE-DOCS.md`). Everything here describes built code or a documented manual
service (rule OT-14); planned work is labelled as planned.

| Product | One line | Status |
|---|---|---|
| [Scanner](#scanner) | Self-serve security monitoring for a small business's websites | Live |
| [Lookout](#lookout) | Managed exposure review: daily checks plus an engineer-written report | Page live, sold by hand; checkout built (#199), switched on once the Stripe prices exist |
| [Exploit](#exploit) | Authorised, contracted penetration testing by engagement | **Not launched. Do not market.** |
| [Phishing awareness](#planned-phishing-awareness) | Simulated phishing and staff training | Built behind `PHISHING_ENABLED` (off); not sending. Do not market |
| Threat Watch | Which newly exploited flaws affect this customer's estate | Live (`THREAT_WATCH_ENABLED`, since 2026-12-14) and included in every plan. Product page: `/threat-watch`. See [`THREAT-WATCH.md`](THREAT-WATCH.md) |
| Asset register | One list of everything the customer owns | Built behind `ASSET_REGISTER_ENABLED` (off). Do not market. See [`ASSET-REGISTER.md`](ASSET-REGISTER.md) |

Detail lives elsewhere and is linked rather than repeated: per-check detail in
[`SCANNER-INVENTORY.md`](SCANNER-INVENTORY.md), gating in
[`FUNCTIONALITY-MATRIX.md`](FUNCTIONALITY-MATRIX.md), routes in
[`API.md`](API.md).

---

## Scanner

### Executive summary

- **What it is.** Automated, continuous security monitoring of the websites a
  business owns. It checks each site on a schedule, explains each finding in
  plain English with fix steps, ranks what to fix first, and tracks fixes over
  time.
- **Who it is for.** UK small businesses and the agencies or IT suppliers who
  look after their sites, plus developers who want a check in their CI.
- **Price.** Basic £20 a month (1 site, weekly scans), Pro £35 (3 sites,
  daily, code and dependency checks, Slack/Teams, evidence pack), Agency £75
  (15 sites, teams, white-label reports, logged-in scanning, SLA tracking,
  portfolio report). One free scan without a plan.
- **Status.** Live at www.hebridescyber.co.uk, with Stripe checkout.

### How it works

```mermaid
flowchart LR
    classDef user fill:#08427b,stroke:#052e56,color:#fff
    classDef app fill:#1168bd,stroke:#0b4884,color:#fff
    classDef job fill:#6a040f,stroke:#370617,color:#fff
    classDef out fill:#2d6a4f,stroke:#1b4332,color:#fff
    U([Owner signs up]):::user --> V[Adds a site and proves ownership<br/>DNS TXT or file]:::app
    V --> Q[(scan_jobs queue)]:::app
    Q --> W[Queue worker: executeScan<br/>passive checks on demand,<br/>fuller profile on the schedule]:::job
    W --> R[Report: score, findings,<br/>fix steps, compliance mapping]:::out
    W --> L[(finding_lifecycle:<br/>first seen, fixed, reopened)]:::app
    L --> F[Findings Explorer: triage,<br/>assign, team view, fix first]:::out
    L --> E[Alerts: critical email, Slack/Teams,<br/>weekly fix email, monthly digest]:::out
    L --> P[Estate map, evidence pack,<br/>scheduled and portfolio reports]:::out
```

1. The owner adds a site and proves they control the domain. Scans never run
   against an unverified domain.
2. A "Run scan" click queues a passive scan, picked up within about a minute;
   results usually arrive in 3 to 5 minutes. Scheduled scans (Basic weekly,
   Pro and Agency daily) use the site's scan profile, which can include the
   active checks.
3. Every scan runs the base passive suite: TLS, headers, DNS and email
   authentication, exposed files, known-vulnerable libraries, CMS checks, a
   crawl, breach data and more. Scheduled scans add the extended suite where
   the profile allows it. With a GitHub repository linked to the site, the
   code checks run too.
4. Each finding is compared with the last scan of the same site: new, still
   open, fixed or reopened. A failed lookup never counts as fixed.
5. The owner works the list in the dashboard and gets alerts.

### Features

- **Reports.** Score, findings with plain-English fix steps (including
  platform-specific steps), compliance mapping, executive PDF, remediation
  pack, share links, CSV/JSON export, SBOM.
- **Prioritisation.** "Fix this first" ranks every open finding across all
  sites with a reason; known-exploited and likely-exploited flags; an
  exploitability band with "Why?" on Pro and up. Findings from a tool the site's
  current profile no longer runs drop out of the ranking (#259).
- **Working the list.** Findings Explorer across all sites; bulk triage
  (accept, false positive, snooze); an accepted risk can have an end date, and
  the weekly email warns before it passes; **assign to a person** with an email to the
  assignee (#249); **team members read the owner's findings** read-only,
  defaulting to "assigned to me" (#250); SLA deadlines (Agency); tickets in
  Jira, Linear, ServiceNow or GitHub with auto-close.
- **Seeing the estate.** Asset inventory; **estate map** of every host with web
  status, certificate expiry, exposed services and open issues (#265);
  "What changed" over 7, 30 or 90 days; new-subdomain and DNS-change alerts;
  certificate reminders at 30, 14, 7 and 1 days; a switch for each of these
  alerts in account settings (`alertKinds.ts`, migration 130);
  lookalike-domain alerts; emerging-threat alerts when a newly exploited CVE
  matches something a site runs.
- **Evidence.** **Security evidence pack** PDF for insurers, supplier
  questionnaires and Cyber Essentials, every answer labelled Evidenced, Gap
  found, Self-declared or Your records (Pro and up, #264); Cyber Essentials
  self-assessment and readiness.
- **Security questionnaire autopilot** (Pro and up). Upload an insurer or
  customer questionnaire as `.xlsx` or `.csv`, confirm the question column (it
  is detected when obvious), and get a draft answer to each question from the
  customer's own evidence only: scan results and score, Microsoft 365 / Google
  Workspace checks, SPF/DKIM/DMARC, the Cyber Essentials self-assessment, the
  device agent, and documents on the public security profile. Every draft
  cites its source and date and carries a confidence level; anything without
  evidence (policies, training, HR, backups, data location) is "Needs your
  answer". The customer accepts, edits or rejects each answer, then exports
  the original rows with Answer, Evidence and Status columns. Accepted answers
  are reused for similar questions in later questionnaires. Optional AI
  rewording through the existing Azure OpenAI deployment, which only rewords
  and falls back to the rule-based draft. Labelled throughout as drafts based
  on scan evidence, not certification.
- **Kit Watch** (Pro and up for now, `/dashboard/cyber-essentials/kit`). The
  customer lists the office kit a website scan never sees, picking each item
  from a catalogue of 54 common UK small-business products (36 checked against KEV): firewalls
  and VPN boxes (Fortinet, SonicWall, Ivanti, Cisco, Citrix, Palo Alto,
  Zyxel, Sophos, WatchGuard), routers (DrayTek, NETGEAR, TP-Link, MikroTik,
  Ubiquiti, Cisco), NAS (Synology, QNAP), CCTV (Hikvision; Dahua and others
  listed only), printers (listed only), Windows, Windows Server, macOS and
  iOS/iPadOS, Microsoft Office and Exchange (end of life only), Veeam,
  ScreenConnect, and cloud accounting, till and booking services (listed, no
  check). "Other" takes free text, which an admin maps to a catalogue entry
  later. It alerts **only** when an item has a flaw on CISA's Known Exploited
  Vulnerabilities list (matched by version through the CVE index, plus new
  KEV additions straight from NVD every 6 hours) or has reached end of life
  (endoflife.date), by email, Slack and Teams, with plain-English steps for
  that kind of kit. With no match it says "no known actively exploited
  issues", never "safe". The customer marks an alert updated with a date and
  note (and the new version); days from alert to update feed the Cyber
  Essentials "security update management" control. Computers reporting
  through the device agent are listed and counted alongside.
- **Email.** Critical-finding alerts; **weekly "one thing to fix" email**
  naming the single most urgent finding, on by default with a switch to turn it
  off (#255); monthly digest; scheduled reports.
- **Code and CI.** Connect a GitHub repository and **link it to one of your
  sites** (#248); secrets, dependencies, Dockerfile, infrastructure-as-code and
  code scanning then run on that site's scans only. A dashboard banner and a
  one-off email prompt owners to link older connections (#267). Fix PRs for
  dependency findings; a CI script and templates; pull-request dependency
  checks.
- **Accounts.** Magic link or password sign-in with TOTP two-factor; "Continue
  with Google" built but hidden until it is set up (#273); API keys with IP
  allowlists; webhooks; teams and roles (Agency); white-label (Agency);
  Microsoft 365 posture checks (Pro and up, tenant consent).

### Data it uses

- **Tables:** `monitored_targets`, `verifications`, `scans`, `scan_results`,
  `scan_jobs`, `finding_lifecycle`, `finding_triage`, `finding_assignments`,
  `asset_inventory`, `repo_connections` (with `target_host`), `subscriptions`
  (plan, alert settings, `notify_weekly_fix`), `teams`, `team_members`,
  `ticket_integrations`, `ticket_links`, `m365_tenants`, `questionnaires`,
  `questionnaire_answers` (087), `kit_items` (088). Schema:
  [`DATA-MODEL.md`](DATA-MODEL.md).
- **External sources:** free public feeds (OSV.dev, NVD, CISA KEV, FIRST EPSS,
  certificate logs, endoflife.date, the Wayback Machine) and optional keyed
  ones (Have I Been Pwned, Google Safe Browsing, WPScan). The local CVE index
  sits in the Supabase Storage bucket `cve-index`.
- **Storage:** Azure Blob for report PDFs and host screenshots.

### Plan gating

All gates go through `src/lib/planAccess.ts`; only an active subscription
grants a tier, and admins are exempt. Basic: 1 site, weekly. Pro: 3 sites,
daily, repository connection, Slack/Teams, uptime, Microsoft 365, evidence
pack, questionnaire autopilot, Kit Watch, exploitability detail. Agency: 15 sites, teams, white-label, logged-in
scanning, SLA tracking, portfolio report. Not plan-gated by design: triage,
assignment, estate map, weekly email (any active subscription), API keys,
share links, tickets. Full table:
[`FUNCTIONALITY-MATRIX.md`](FUNCTIONALITY-MATRIX.md) §6.

---

## Lookout

### Executive summary

- **What it is.** A managed exposure review. Daily automated checks of what
  the internet can see of a business, and an engineer-written report on what
  to fix first, who should fix it and why it matters. It sends no injection or
  attack traffic and is not a penetration test.
- **Who it is for.** Small businesses that want a person to read the results
  and tell them what matters, often because an insurer or customer asks.
- **Price.** Essentials £149 a month (£399 a quarter or £1,490 a year):
  up to 3 monitored sites, quarterly report and review call. Assured £299 a
  month (£799 a quarter or £2,990 a year): up to 10 sites, monthly
  report, two calls a quarter, help with Cyber Essentials and insurance
  questionnaires. Extras quoted.
- **Status.** The `/lookout` page is live (also forwarded from
  `lookout.hebridescyber.co.uk`) with "Book a call", and the service is sold by
  hand. The report tooling is built and usable now. Checkout is built (#199,
  merged 2026-11-20): `lookout_essentials` and `lookout_assured` plans in
  `src/lib/planAccess.ts`, monthly, quarterly and annual prices in
  `create-checkout-session.ts`, and the `LookoutCheckout` button on
  `/pricing`. Each plan and period can be bought once its
  `STRIPE_PRICE_LOOKOUT_*` price is set; until then its card offers a call
  (`/api/stripe/open-plans` says which are open). `/lookout` itself still offers "Book a call" only.

### How it works

```mermaid
flowchart LR
    classDef user fill:#08427b,stroke:#052e56,color:#fff
    classDef app fill:#1168bd,stroke:#0b4884,color:#fff
    classDef job fill:#6a040f,stroke:#370617,color:#fff
    classDef out fill:#2d6a4f,stroke:#1b4332,color:#fff
    C([Customer: scoping call,<br/>verified domains]):::user --> S[Sites set to the<br/>non-intrusive exposure profile]:::app
    S --> D[Daily scans: web, TLS, DNS and email,<br/>exposed services, screenshots,<br/>Microsoft 365 posture]:::job
    D --> K[(Findings, ranking, drift,<br/>lookalikes, breach data)]:::app
    K --> A[Analyst: draft report in admin panel,<br/>customer found by email]:::user
    A --> E[Edit items: include, priority,<br/>business impact, who fixes it]:::app
    E --> P[Publish]:::app
    P --> R[Customer report page<br/>+ dated PDF with estate gallery]:::out
    R --> Ack[Customer acknowledges<br/>report is then frozen]:::out
    R --> Call[Review call,<br/>fix confirmed at next report]:::user
```

1. Scoping call, then the customer verifies each domain. Their sites are set
   to the `exposure` profile, which runs only non-intrusive checks.
2. Daily scans collect findings, host screenshots and posture data.
3. At the end of the period the analyst creates a draft in the admin panel's
   Lookout tab, finding the customer by sign-up email (#256). The draft is
   prefilled from the estate ranking, the period's drift, new lookalike domains
   and breach data. With Threat Watch on, major threats still open are listed
   separately, and stay out of the fix list until the analyst ticks them.
4. The analyst chooses which items to include, sets priorities, writes the
   business impact and a note, names who fixes each one (the customer, their
   IT supplier, their hosting provider) and publishes.
5. The customer reads the report at `/dashboard/lookout`, downloads the dated
   PDF and acknowledges it. Acknowledging is not acceptance of risk. A
   published report can be corrected until it is acknowledged.

### Features

- **The report (#242).** Period, summary, prioritised items with severity,
  site, who fixes it, why it matters and the engineer's note; acknowledgement.
- **Stays as sent.** Each published version is kept with its fingerprint, and
  the customer can download any of them. A second person can be required to
  publish, one who hasn't changed the report (`REPORT_SECOND_REVIEWER`, off by
  default).
- **What happened to last time's findings.** Fixed, still there, decided, or
  not checked since. Never "fixed" without a check that looked. A threat that was
  only possibly exposed is never called more than that.
- **Dated PDF and estate gallery (#252).** `lookout-report-<period end>.pdf`,
  with up to 12 host screenshots from the latest scan in the period, so
  forgotten sites show at a glance. Admins can preview drafts.
- **Lookalike domains (#253).** Registered lookalikes of the customer's domain
  that our weekly sweep spotted in the period, how each differs and when it
  was found, plus how many were known before. New drafts get a summary line.
- **Breached email accounts (#258).** Per site, known breaches that included
  addresses on the domain: name, date, address count and the kinds of data
  leaked. Counts and breach names only; no individual address is stored or
  shown. Left out entirely until `HIBP_API_KEY` is set, and shows "not
  enabled yet" for a domain not verified with the breach service.
- **Analyst workflow (#256).** Start a report from the customer's email
  instead of copying a user id.
- **Shared with Scanner and used by Lookout:** the exposure profile, fix-first
  ranking, "What changed" drift, the estate map (#265), the evidence pack
  (#264; Pro-gated in Scanner, and an "insurance evidence pack" is listed as a
  quoted Lookout extra), Microsoft 365 posture checks, and Google Workspace
  posture checks (built, switched off for now).

### Data it uses

`lookout_reports`, `lookout_report_items` (migration 075) and
`lookout_report_versions` (125, all service role only), plus the customer's `finding_lifecycle`, `finding_triage`, the estate
ranking, `lookalike_domains`, each site's latest scan's breach result and host
screenshots in Azure Blob. The PDF is rendered on request and not stored.

### Plan gating

Reports are created by an admin for a named customer, and a customer sees
only their own published reports. Lookout plans (`isLookoutPlan` in
`planAccess.ts`) are capped to the `exposure` profile by the queue worker
(`run-queued-scan-jobs.ts`, audited as `lookout_scan.profile_lowered`). There
is no included-estate (site count) limit per Lookout tier yet.

---

## Exploit

> **Not launched. It must not be marketed, advertised or linked** until the
> owner signs it off (contract, cover and a go decision). The
> `/exploit` page is noindex, unlinked from the main site, absent from the
> sitemap and carries a "not yet available" banner.

### Executive summary

- **What it is.** Authorised penetration testing by engagement: a fixed,
  written scope; a signed contract and written authorisation; non-destructive
  settings; an agreed testing window with an immediate stop; and an
  engineer-written report of which exposures a real attacker could use.
- **Who it is for.** Businesses that need a contracted test, for example for
  a customer, an insurer or a compliance requirement, and that already know
  their exposure from Scanner or Lookout.
- **Price.** Quoted per engagement. Engagements are booked by hand, never by
  self-serve checkout.
- **Status.** Not launched. The platform is built (below). What is left is the
  owner's: contract, cover, wording and the go decision.

### How it would work

```mermaid
flowchart LR
    classDef user fill:#08427b,stroke:#052e56,color:#fff
    classDef app fill:#1168bd,stroke:#0b4884,color:#fff
    classDef gate fill:#e85d04,stroke:#9a3b00,color:#fff
    classDef out fill:#2d6a4f,stroke:#1b4332,color:#fff
    I([Intake: customer confirms<br/>ownership or authority]):::user --> SC[Written scope:<br/>in and out of scope]:::app
    SC --> AU[Signed contract and written<br/>authorisation, expires within 30 days]:::app
    AU --> G{Worker gate:<br/>Tier A, current authorisation,<br/>verified domain}:::gate
    G -->|any check fails| SAFE[Run as safe profile<br/>and record the refusal]:::app
    G -->|all pass| T[Testing inside the agreed window,<br/>non-destructive settings]:::app
    T --> STOP[Customer stop button<br/>and window close halt it]:::app
    T --> AN[Exploitability analysis<br/>of stored findings]:::app
    AN --> RP[Engineer-written report]:::out
    RP --> RT[Retests of what was fixed]:::app
    RT --> LT[Testing letter anyone can check]:::out
```

### What is built

- **Authorisation records.** `POST /api/account/offensive-authorization`
  (Tier A, session only) records a per-site authorisation with an
  acknowledgement and scope text. For an engagement it also records the window,
  testing times and exclusions the customer saw, and has to be signed again if
  those widen. Since #280 it **must expire within 30 days**,
  and migration 082 gave every open-ended authorisation a 30-day expiry.
- **The worker gate.** An offensive job runs only when the owner is on Tier A,
  holds a current authorisation for the target signed for an engagement, and the
  domain is verified. If the engagement refuses (stopped, or outside its scope
  or times) the job ends and nothing runs; any other refusal runs it as `safe`.
  Refusals are audited. The Tier A plan is
  not sold or shown on the pricing page. While active testing is switched off
  (`activeTesting.ts`) even a run that passes is passive: the Engagements tab
  says so, no re-check is planned as ready, and the audit record of the run
  carries `active_testing: false`.
- **The engagement record.** Scope, contacts, testing windows, signed contract
  and rules of engagement, and expiry (admin Engagements tab). The worker
  checks the signed scope, window and expiry before and during a run, and tests
  prove it stays in scope and stops when told.
- **The stop button.** The customer or an admin can stop an engagement at any
  time. A test under way ends within about half a minute and no new one starts.
  Routine passive scans carry on, except of a site whose scan type is authorised
  testing, which isn't scanned until that is changed.
- **During the test.** The customer sees which areas are done and each finding
  as it is confirmed. A defence check compares what we did with what their team
  noticed, and says where to improve first.
- **Bringing in results.** An analyst can add findings from a Nessus, Burp
  Suite, OWASP ZAP, Nmap, Nuclei, Greenbone or SARIF file, or from a
  spreadsheet saved as CSV. Their browser reads the file and shows a
  preview; only the ticked findings on in-scope systems are saved, as drafts a
  person must confirm. Wording can be saved to a library and used again, with
  the customer's systems and email addresses taken out.
- **Screenshots.** An analyst can add pictures to a finding as evidence. They
  are encrypted, the customer sees them once the finding is confirmed, and they
  are deleted with the rest of the evidence.
- **Clearing up.** Testers record anything they add to a customer's system, such
  as a test account, and mark it when they remove it. The customer sees the list,
  and is asked to remove what we can't. A report can't be published until each
  one is dealt with, and it says what became of them.
- **The report.** An analyst writes it, the customer reads and downloads it.
  It says what was tested and what wasn't.
- **After the report.** Two retests within 60 days unless the engagement says
  otherwise, and a letter whose code anyone can check. Letters are off
  (`EXPLOIT_LETTERS_ENABLED`) until the wording is signed off.
- **Handling.** Who approved the test, and which version of its details, is
  recorded, and can have to be someone who didn't write them
  (`EXPLOIT_SECOND_APPROVER`). Sign-ins for the test are encrypted and
  erased when it ends. Evidence is deleted on a date, and every time our side
  opens it is recorded.
- **Talking.** Private messages, and alerts when testing starts or stops, a
  critical finding is confirmed or the report is ready. A form to ask for a
  test is off (`EXPLOIT_REQUESTS_ENABLED`) until launch.
- **Getting ready.** Eight things for the customer to sort out before a test.
  It is advice, and never authorises or holds up a test.
- **Living with a risk.** The customer can decide not to fix something for now,
  with a reason, a named person and a review date. It comes back after that.
- **Who tests.** Our testers are listed with the qualifications someone has
  checked. The customer sees who is on their test, and we are warned when
  someone is booked twice.
- **How fixing is going.** Open, fixed and accepted across every test, the
  typical time to fix, and a spreadsheet of the findings.
- **Launch check.** Admins see what is set up. It never says "ready": the
  owner's own steps are the owner's to confirm.
- **The API.** Read-only routes and webhook events for the customer's own
  engagements, kept out of the public reference until launch
  ([`EXPLOIT-API.md`](EXPLOIT-API.md)).
- **Exploitability analysis engine.** Pure analysis of findings a scan already
  holds; it sends nothing (enforced by lint rules and tests). Its summary band
  already appears in Scanner for Pro and up. Inside an engagement it also
  maps how findings could combine, on the customer's engagement page, and
  plans which findings are worth a safe re-check, in the admin Engagements tab.
- **The product page.** `/exploit`, noindex, with the "not yet available"
  banner.

### Data it uses

`offensive_scan_authorizations` (with `expires_at`), `monitored_targets`,
`verifications`, `exploitability_assessments`, `engagements` and the
`engagement_*` tables ([`DATA-MODEL.md`](DATA-MODEL.md)), and `exploit_chains`
and `exploit_simulations`.

### Plan gating

Tier A for authorisations and the offensive profile, enforced on the server
and again in the worker. Customer engagements will not be self-serve.

### Design

[`EXPLOITABILITY-ENGINE.md`](EXPLOITABILITY-ENGINE.md); the product plan is in
the private docs repo.

---

## Planned: phishing awareness

**Built, not sending, not marketed.** Phases 1 and 2 of the design are in
code (`src/lib/phishing/`, admin Phishing tab, `/lesson` and `/training`
pages, `pages/api/{phishing,awareness,training}/*`, migration 089,
`phishing-jobs.yml`), behind `PHISHING_ENABLED`, which is off, so every job
run is skipped. Live sending waits on legal sign-off and sending domains
(owner items in the private repo). Simulated phishing campaigns for a
customer's staff, with a short course for anyone who clicks. The design in
[`PHISHING-AWARENESS-DESIGN.md`](PHISHING-AWARENESS-DESIGN.md) is supportive
rather than punitive (the reporting rate is the headline measure), never
captures credentials, needs a written authorisation per campaign, avoids
real-brand impersonation by default and sends from dedicated domains, never
hebridescyber.co.uk. Proposed phases: a managed pilot inside Lookout, then
self-serve for Pro and up, then a report button for Outlook and Gmail.
