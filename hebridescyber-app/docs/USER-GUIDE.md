# Hebrides Cyber — Product Guide

What this product does, who it's for, how the pieces fit together end to
end, and the workflows and user stories that drove each feature. Written
for anyone who needs the product picture without reading source code —
teammates, stakeholders, or a new contributor before they dive into
`CLAUDE.md`'s technical reference.

For "how do I run this locally / deploy it," see this same folder's
`README.md` (not the git root — see `docs/README.md` for the full doc map
and why this repo has two roots). For API details, see `docs/API.md`. For
the technical architecture and security model, see `docs/architecture.md`
and `docs/security.md`. For exactly what's gated by plan and how, see
`docs/FUNCTIONALITY-MATRIX.md` — this guide describes intended behaviour;
that file describes what the code actually enforces, and the two don't
always agree yet (flagged inline below where they don't).

---

## 1. What it is

Hebrides Cyber is an automated website security scanning platform: point it
at a domain you own, and it runs dozens of real, evidence-based checks —
TLS configuration, security headers, DNS email authentication, exposed
files, cloud storage misconfiguration, outdated software, CMS-specific
vulnerabilities, and more — then turns the results into a scored report
with specific, copy-pasteable fixes for each issue. Scans repeat on a
schedule so a customer sees their security posture trend over time, not
just a one-off snapshot.

It is built for the gap between "too small to afford a real penetration
test" and "too exposed to ignore security entirely" — small businesses,
SaaS teams, and agencies managing multiple client sites.

## 2. Who it's for (personas)

- **The free evaluator** — a small business owner who found the site via
  search or referral, wants to know "is my website actually secure"
  without committing to anything, and gets one free scan to find out.
- **The paying SMB customer** — runs a small SaaS or business site,
  subscribes to Basic or Pro for recurring scans and alerting, doesn't
  have (and doesn't want) an in-house security person.
- **The agency** — manages security posture across several client sites,
  needs white-labelled reports to hand to clients, and wants alerts routed
  into whatever tool their team already lives in (Slack, Teams, Jira,
  Linear).
- **The developer** — wants security checks wired into CI so a pull
  request fails on a newly introduced high-severity issue, not a manual
  dashboard visit.
- **The admin/operator** — runs the platform itself, not a scan target.
  Needs cross-customer visibility (who's on what plan, which scans are
  stuck, what's in the queue), the ability to intervene on a specific
  customer's behalf (retry/cancel a scan), and an audit trail of every
  privileged action taken, their own or another admin's.

## 3. Feature overview

### 3.1 Scanning

**Base passive suite** — runs on every scan, regardless of plan: TLS/
certificate grading, OWASP security headers + CSP grading, DNS email
authentication (SPF/DKIM/DMARC/MTA-STS/TLS-RPT) + CAA + DNSSEC, sensitive
file exposure (`.env`, `.git`, config backups, debug endpoints), directory
listing detection, cloud storage misconfiguration (S3/Azure Blob/GCS),
technology fingerprinting, open port exposure (direct TCP connect to 30
fixed security-relevant ports, plus any CVEs Shodan's InternetDB already
associates with your IP),
headless-browser page health (mixed content, console errors), Certificate
Transparency subdomain discovery, WordPress/Joomla/Drupal deep scans once
that CMS is fingerprinted, vulnerable JS library detection (live CVE
lookup), Subresource Integrity checks, Google Safe Browsing malware/
phishing flags, Wayback Machine historical-URL discovery, and HaveIBeenPwned
domain breach exposure.

**Injected-content / page-compromise detection** — as the site crawler walks
each page, it also reads the HTML a visitor receives for the tell-tale traces
of a hacked site: a hidden iframe pointing at another site, an obfuscated
inline script (a long encoded payload handed to `eval`/`document.write`), an
in-browser cryptocurrency miner, a hidden block of SEO-spam links, or a
defaced page title. It never runs, fetches or follows anything — it is a
pattern match on markup — and it reports only high-confidence signals that
legitimate sites don't produce, so a clean result means "no such traces on the
pages we visited", not "the server is clean".

**WordPress plugin CVE matching** — plugin versions detected on the target
are checked against the real WPScan Vulnerability Database, not just
reported as "detected" with no risk signal.

**Extended active-tool suite** — runs only on the scheduled monitoring path
(nightly, via GitHub Actions, where real binaries can run): nmap, broad network
exposure scanning (naabu top-1000 port discovery feeding nmap service detection
on whatever's open — so a risky service on an unusual port is caught, not just
the 30 fixed ports the base scan checks), nuclei
(template set scoped to the target's actual detected technologies, not the
entire default template library), Subfinder subdomain takeover detection, httpx live-host probing
(which of the discovered subdomains actually serve a web app, and what each one
runs), testssl.sh deep TLS
analysis. A connected GitHub repository
additionally unlocks Gitleaks secret scanning, real dependency-manifest
vulnerability scanning (npm/pip/Composer, checked against OSV.dev), and
Dockerfile base-image freshness checks.

**Active testing is switched off** (`src/lib/activeTesting.ts`). Every scan and
recheck is passive, whatever profile is chosen: ZAP crawls without its active
scan, nuclei and testssl.sh run without the templates and probes that send test
input, and the injection testers, path and parameter guessing, WAF probing and
CMS scanners don't run. Customers' own nuclei checks are paused too, and the API
and scan reports say so ([CUSTOM-CHECKS.md](CUSTOM-CHECKS.md)).

**Authenticated scanning** (Agency plan): give a monitored site a sign-in and
its scheduled scans also check what is behind it. On the Assets page, choose
"Add a sign-in for scans" and pick one:

| Sign-in | Use it for |
|---|---|
| Log in for me | A login form with a username and password, with or without a code from an authenticator app |
| Session cookie | A cookie copied from a signed-in browser. Stops working when that session ends |
| Username and password | Sites where the browser itself asks (Basic authentication) |
| Access token or API key | An API. Sent as `Authorization: Bearer`, or in a header you name |
| OAuth2 client | An API that uses client credentials. Each scan asks for a new token |

Tokens and OAuth2 clients need a verified domain and an `https://` site. Use a
test account with as little access as you can.

The scan then crawls the pages that sign-in can reach. If the site has an API
description (uploaded, or published by the site), it also reads up to 20 of the
endpoints in it. It only sends GET requests, and leaves out endpoints that need a
record's ID or sound like an action. The report lists each endpoint, and why any
were left out. The sign-in is only ever sent to the site itself, and what an
endpoint answers is never kept.

If the sign-in is refused, runs out or is lost part-way, the report says so and
earlier findings stay open. This isn't access-control (IDOR) testing.

**Third-party tools.** This service uses the Nmap Security Scanner
(https://nmap.org/) to perform its network service detection. Scheduled
scans also run other open-source tools (nuclei, OWASP ZAP, testssl.sh,
Trivy, Gitleaks, Opengrep and others), each unmodified, as a separate
program under its own licence. The full list, with each licence, is in
`SCANNER-INVENTORY.md`. The same notice is on `/what-we-check`.

### 3.2 Compliance mapping

Every finding that genuinely maps to one is tagged against Cyber Essentials
(the UK NCSC scheme), OWASP Top 10:2025, and/or CIS Controls v8 — plus a
Cyber Essentials-specific 5-control breakdown on the scan report,
explicitly labelled an automated indicator, never a certification claim.
ISO 27001 controls are those of the 2022 edition. A
finding with no framework tag means "doesn't genuinely apply to any of the
three," never a forced mapping.

The **Cyber Essentials** page also asks what a scan can't see. If you have
computers with our agent (Pro and up), what they report appears beside each
answer: firewall, malware protection, guest account, screen lock, supported
operating system, updates within 14 days and how many administrators. It never
answers for you, because other devices may not have the agent. If a device
contradicts a "Yes", that answer stops counting as met until you fix it or
change it. A device that has gone quiet counts as not known.

The questions follow the rules in force since April 2026. Four answers would
fail the whole assessment by themselves: multi-factor authentication (MFA) for
everyone, MFA for administrators, and updates within 14 days for operating
systems and for applications. The page names any of them that isn't a "Yes".
List your **cloud services** too, because none can be left out of the
assessment: one that offers MFA without it turned on counts against your MFA
answers. If you already hold a certificate, add the date it runs out and we
email you 60 days before, 14 days before, and if it runs out.

**Security questionnaires (Pro and above).** Under Dashboard → Questionnaires, upload the spreadsheet (`.xlsx` or `.csv`) or Word file (`.docx`) a customer or insurer sent you. We draft an answer to each question from evidence you already hold with us, say where it came from, and leave the rest for you. You accept, edit or reject each one. A spreadsheet comes back with the answers added as columns. For a Word file, choose the original again and we write your accepted answers into it, leaving the rest as it was. We don't keep the file, and we refuse one whose questions have changed. In a Word file we look for questions in tables, and for lines that end with a question mark or ask you to describe or confirm something, so check that none was missed. Questions inside text boxes aren't read, and older `.doc` files need saving as `.docx` first.

**Suppliers (Pro and above).** Under Dashboard → Suppliers, list the companies you rely on: what each holds or can reach, how much you depend on them, whether the contract covers security, the certificates they've given you and when you last reviewed them. We email you when a review falls due, and 30 days before a certificate runs out, once for each date. Questionnaires use the register to draft answers about your suppliers, with counts and never names. It is your own record: we don't score suppliers or check what you enter. Up to 500.

### 3.3 Reporting and output

- **Scored report** (0–100, weighted by finding severity) with a plain-
  English executive summary (AI-generated if Azure OpenAI is configured,
  otherwise a solid deterministic summary).
- **New/Fixed/Unchanged** — every finding carries a stable identity, so a
  re-scan shows exactly what changed since last time.
- **Score trend chart** across every past scan of the same target.
- **PDF export** and **CSV/JSON export** (the latter for spreadsheets or
  a customer's own reporting pipeline).
- **Scheduled reports** (paid plans, Dashboard → Integrations → Cloud &
  reporting) — a daily, weekly or monthly email covering every monitored
  site: each site's score, finding counts by severity and last scan date.
  PDF (attached; the default), CSV or JSON (both in the email body). If the
  PDF can't be generated on the day, that email carries CSV instead and says
  so. Counts are open findings only: false positives and accepted or
  snoozed risks are left out, as on the dashboard. Reports stop while the
  subscription isn't active and resume when it is. The API (`docs/API.md`)
  can also schedule a report for a single site. The email, PDF and JSON
  also list the top 10 findings to fix first, with the reason for each.
- **"Fix this first"** — one ranked list of open findings across all your
  sites, on the dashboard and under Findings → "Fix first", each with a
  plain-English reason ("High severity, KEV listed, on a high-criticality
  site"). Tell it which sites matter most under Assets → monitored sites →
  criticality (and whether a site is production or staging). Accepted,
  false-positive and snoozed findings drop out. Also
  `GET /api/v1/findings?sort=priority`.
- **Files on a finding** (Pro and up): attach a picture, PDF or text file, such as a
  change request or a log, under a finding's "Status and comments". Up to 2 MB each
  and 10 a finding. Stored encrypted, and open to your account and its team.
- **Search your findings** — type a problem, site or CVE number under Findings.
  Every word must appear. It works with the filters, the CSV export and saved views.
  Give a finding to a colleague, change its status or check it's fixed from the
  list itself. On a team's account, admins and developers can do the last two.
- **Add several sites at once** — under Assets → monitored sites, paste a list or
  choose a CSV. You see what would happen to every line before anything is
  added. Adding a site doesn't prove it's yours: each domain still needs proof
  before scheduled scans run.
- **One tag at a time** — with the asset register, the Tag box on the Overview
  counts only what carries that tag, or none (`docs/PULSE.md`).
- **What our scans send** — `/scan-traffic` is a public page for whoever reads
  a site's logs.
- **Shareable, read-only report links** and a **score badge** for embedding.
- **White-label branding** (Agency) — a customer's own logo/name on PDF
  reports.

### 3.4 Remediation — five distinct, complementary paths

1. **Static remediation text** on every finding — specific, copy-pasteable
   fix instructions (config snippets for nginx/Apache/Next.js/Azure, not
   generic advice).
2. **AI-tailored fix** (on demand, per finding) — sends the finding plus
   the target's detected tech stack to Azure OpenAI for a stack-specific
   version of the fix.
3. **Automated remediation pull request** — opens a real GitHub PR with a
   `SECURITY-FIXES.md` summary; for dependency findings, it bumps the
   actual `package.json` version when OSV.dev names a safe, same-major-
   version fix.
4. **Ticket creation** — turns a finding into a real Jira issue or Linear
   issue, reusing the same remediation text rather than writing new prose.
   Ticketing the same finding twice adds a "re-detected" comment to the
   existing issue instead of opening a duplicate, and if that issue was
   deleted in your tracker a fresh one is opened rather than silently
   nothing. Optionally (off by default, per integration), a later scan that
   no longer finds the issue moves its ticket to your workflow's done status
   and comments when it was verified — nothing in your tracker moves unless
   you turn that on. If your tracker refuses, we try again after each later
   scan of that site.
5. **"Check it's fixed"** (on demand, from the report or the Findings list) — just pushed a fix and
   don't want to wait for the next scheduled scan? Most findings are answered
   in a few minutes by a quick scan of the site. A finding from a deep check
   (nuclei, ZAP, nmap, deep TLS, dependency scanning and the like) is answered
   by running only the check that found it, usually within half an hour: up
   to ten a day. Only that finding changes. A few deep findings depend on
   several checks together, or on a connected cloud account; those need the
   site's full scan, which is queued straight away and can take an hour or
   more: up to three a day. Both need an active plan and a monitored site,
   inside its scan window. If the check that found the issue doesn't finish,
   you're told it couldn't be checked, never that it's fixed.

### 3.5 Notifications

Slack and Microsoft Teams webhooks (independent — set either, both, or
neither), critical-finding email alerts (every active plan, including
Basic), outbound webhooks when a scan completes, fails or finds something new
(HMAC-signed, for anyone building their own integration, and sent again for
most of a day if your endpoint doesn't accept one), and the monthly digest
email.

**Notices.** Dashboard → Notices lists the alerts we've sent you in the last 90 days, newest first, with a count of the unread ones in the menu. Each colleague sees their own list, and someone who leaves a team stops seeing that account's. Regular summaries, such as the weekly and monthly emails, aren't listed. Dashboard → Alerts is where you see which messages are on.

**Setting up Microsoft Teams.** In Teams, open the Workflows app and choose the template "Send webhook alerts to a channel" (not the ones limited to specific people or your organisation). Pick the channel, copy the webhook URL, and paste it under Dashboard → Integrations → Microsoft Teams. Save, then press "Send test" and check that the message appears in the channel. Links made with the older Incoming Webhook connector no longer work, because Microsoft retired it in May 2026; the Integrations page tells you if yours is one. Slack has the same "Send test" button, and **Remove** takes a saved channel away. To post to several channels, add each Teams or Slack link under Integrations → Webhooks and choose its events: we post a readable message there. If Slack or Teams stops accepting your alerts, we email you once and show a warning on the Integrations page until it works again.

**Scan windows.** Under Assets → monitored sites → scan window, choose the hours a site's scheduled scans may start in, and the time zone. The shortest is 4 hours. We check a few times a day, so a longer window is less likely to miss a day. "Scan now" ignores the window.

**Pages never to visit.** Under Assets → monitored sites → pages never to visit, list any page our scans must keep away from, one per line: `/admin` covers that page and everything under it, and `*` stands for any text, as in `/basket/*/remove`. Every scan and recheck of the site keeps to the list, "Scan now" included. We can't report problems on those pages, and a finding already open on one stays open, because nobody has looked. So does one that may have been on such a page, until a later scan sees it somewhere else. The known-flaw templates and two link finders can't keep to a list, so they don't run on a site that has one, and the report says so. If a page sends visitors on to a listed page with a redirect after it has loaded, the browser part of a scan may follow it.

**Lookout: who we contact.** On Lookout, list up to 10 people under Dashboard → Lookout → Reports. For each, choose whether we email them when a report is ready, and where they come in the order we ring people about something urgent. The email says only that a report is ready: whoever holds the account signs in to read or share it, and the people you list get no access. The call order isn't an emergency line, and we can't promise when we'd ring. We always email the account owner about a new report.

**On-call paging.** Connect PagerDuty or Opsgenie under Dashboard → Integrations → On-call alerting, and each new critical finding pages your on-call team. The page closes once a later scan confirms the fix. If the service doesn't accept a page, we try again every 10 minutes or so: for up to 7 days for a finding, and a day for Threat Watch. The owner gets one email, and the Integrations page says what went wrong. "Send a test" opens a page and closes it, and "Change key" replaces the key without disconnecting.

**Uptime monitoring (Pro and above).** Connect your own UptimeRobot account under Dashboard → Integrations → Uptime monitoring (the free UptimeRobot plan checks every 5 minutes). Hebrides creates monitors for your verified sites in your account, shows whether each is up or down (on the Integrations card and next to each site under Assets → monitored sites), and sends one message (email, plus Slack/Teams if set) when a site goes down and one when it recovers. Your monitors and UptimeRobot's terms stay with your account; disconnecting here does not delete them.

**Cancelling a scan.** Open a scan that hasn't finished and choose Cancel. One that is running starts no new tools after about half a minute, but checks already under way finish first, which can take a few minutes. Nothing it found is kept.

### 3.6 Scheduling and the public API

Scans run on-demand (dashboard button or `POST /api/v1/scans`, queued and
usually complete within about a minute) or on a nightly schedule for
monitored targets, cadence tiered by plan (Basic weekly, Pro/Agency daily —
the cadence logic itself has no Agency-only restriction). **Fixed as of
2026-08-28** (`docs/ENHANCEMENTS.md` E-01): the dashboard's "add a target"
UI now renders for any active plan, with server-enforced per-plan caps
(Basic 1 / Pro 3 / Agency 15). `docs/ROADMAP.md` POC-1's own verify step
(a real scheduled-scan run against a staging account) hasn't been re-run
since the fix landed — don't treat this as fully proven until that's done.
The public REST
API (`docs/API.md`) supports listing scans, fetching a full report with
New/Fixed diffing, exporting findings, reading score trends, listing and
adding monitored sites, and reading each device's patch status —
authenticated by session or API key. A packaged GitHub Action wraps the API
for CI, gating a build on newly introduced findings above a configurable
severity.

### 3.6a Continuous attack-surface monitoring

Capabilities that watch your external surface between scans, not just
during them:

- **Standalone EASM discovery** (SCALE-2) — a sweep runs every ~6 hours,
  independent of your scan cadence, finding new subdomains for every verified
  monitored domain via Certificate Transparency. A subdomain that gets its
  first certificate shows up in your discovered-assets inventory within hours
  rather than at your next full scan, and the next scheduled scan alerts you to
  it. It never brute-forces; it only populates the inventory.
- **Change history** — the Changes tab under Assets compares each scan with
  the last good one: new hostnames, certificates, DNS records, software
  versions and open ports. A check that failed is listed as a gap, never as a
  change.
- **New service and software alerts** — when a scan sees an open port (other
  than 80 and 443) or a technology that none of the site's last five scans
  saw, you get an email, and a Slack or Teams message if set up. Active plans
  only.
- **Lookalike domains** — every week or so we check public certificate records
  for registered domains one character away from yours. For each one, record
  where it stands, who you reported it to and a note. If you mark one as taken
  down and a new certificate is later issued for it, it goes back on your list
  and we tell you again. We never contact the domain, and can't have one taken
  down for you.
- **Software parts lists** (Pro and up) — upload a supplier's or your own SBOM
  (CycloneDX or SPDX 2, in JSON) under Threat Watch. We check each part's version
  against published flaws about once a day, say which are being used in attacks
  and which version fixes them, and email you when a new one is. Parts we couldn't
  check are counted, so a short list is never mistaken for an all-clear. Your
  build can send its own list each time, with the packaged GitHub Action
  (`mode: parts-list`) or `POST /api/v1/software-lists`, using an API key with
  "Send software parts lists" ticked. If a flaw doesn't affect you, press
  **Doesn't affect us**, say why and choose when to look again. It stops counting,
  but it isn't shown as fixed. It counts again after that date, for a new version
  of the part, or if the flaw starts being used in attacks. A Threat Watch report
  can include parts lists: tick that section. Your team can open the lists too:
  admins and developers can upload, check and set flaws aside, and auditors and
  members can read. On the Agency plan you can keep up to 50 lists, choose which
  client each is for, see each client's count on the Clients page, and download
  a client's lists when you hand them over. Auditors and members never see a list
  kept for a client.
- **Threat Watch deadlines and notes** — we tell you three days before a fix
  deadline, when one is missed, and a week before a risk you accepted ends. Your
  team can write notes on each affected system, and only the person who wrote one
  can delete it. Reports give each threat's CVEs, how sure we are and why, and
  say what the check can't tell you.
- **DMARC aggregate (RUA) reports** (E-66) — the half of the retired NCSC Mail
  Check a DNS lookup can't give you. A DNS check only tells you a DMARC record
  exists and its policy; the daily aggregate reports mailbox providers send to
  your record's `rua=` address tell you *who is actually sending mail as your
  domain and how much of it passes SPF/DKIM*. On the Assets page, generate a
  private ingest URL and point a mailbox/forwarding provider at it; incoming
  reports are parsed and summarised per sending source, with an alignment
  percentage per report. See `docs/API.md`'s `/api/dmarc/ingest`.
- **Cloud posture — IAM & encryption** (SCALE-3) — in addition to the public-
  storage checks, a connected cloud credential (Agency) now also flags a
  missing/weak AWS IAM account password policy and Azure Storage accounts
  without infrastructure (double) encryption at rest. Read-only, same stored
  credential; findings are mapped to the usual compliance frameworks.
- **Systems in your cloud accounts** (SC-35, Agency): connect Azure, AWS or Cloudflare (its DNS) on
  Integrations with read-only access, and every day we list what each account
  has open to the internet and add it to your assets, with the name you gave it
  and where it runs. That finds systems nobody remembers. Integrations says how
  many were found, when, and anything we weren't allowed to read. Listing a
  system never scans it: add it as a site if you want that.

### 3.7 Billing and plans

Free (one scan, ever), Basic (weekly automated scans), Pro (daily scans,
dependency monitoring, Slack/Teams alerts), Agency (multi-site monitoring,
white-label reports, authenticated scanning, team collaboration). Stripe
Checkout + webhooks keep subscription state in sync.

**What's actually enforced vs. advertised**: server-side plan gating today
covers the free-tier scan cap, scan cadence, Slack/Teams alerts, and
white-label branding — see the previous section's gap on scheduled-scan
access, and `docs/FUNCTIONALITY-MATRIX.md` §5/§6 for the complete picture
of which other tier differences (dependency monitoring, multi-site
monitoring, authenticated scanning, team collaboration) are not currently
server-enforced. This section describes what the product is *designed* and
*sold* to do; the matrix describes what the code actually checks.

If a payment fails, we email the account once. Scans and paid features carry on
for 7 days, and the dashboard shows the date. If the payment still hasn't gone
through they pause, with one more email, and start again by themselves once it
does.

### 3.7a Your account and your data

- **Terms.** Creating an account needs the Terms of Service ticked. Anyone who
  hasn't accepted the current version, including people who sign up with
  Google, is asked at the top of the dashboard until they do.
- **Download your data.** Account, "Your data" gives a JSON file of the
  account, sites, findings, settings and history, up to three times an hour.
  Passwords, tokens and webhook addresses are left out. The file lists what
  else isn't in it and why. A team member gets their own data, not the owner's.
- **Activity log.** Account, "Open the activity log" lists who changed what and
  when: the team and roles, keys and connections, sites and scans, findings,
  testing and reports. Pick a part and a period, and download it as CSV or JSON.
  To have your own monitoring tools collect it, make an API key with "Read the
  activity log" ticked and use `GET /api/v1/activity`.
  On Agency we can send it to them instead: Integrations, "Monitoring system
  (SIEM)". Add its address, choose the format (JSON, CEF or LEEF) and tick the
  activity log. It starts from then, every 10 minutes or so. If your system stops
  answering we keep trying and send what it missed, so an event can arrive twice.
  Each has an id. The same connection can take completed scans and Threat Watch
  alerts. Ones it doesn't accept wait for up to 7 days and are sent again. After
  an hour of failures the owner gets one email. Beside each connection you can
  see how many are waiting, send a test event, and change its address or sign-in.
  The owner can read it, and so can the team's admins and auditors. Entries are
  kept for 12 months and can't be edited: we keep a fingerprint of each, compare them all
  every night, and the page says when we last did and what we found.
  Phishing tests aren't in it, as a reader could be one of
  the people tested. Two-factor changes appear when made on the account page.

- **Penetration-test report for a board.** On a test's page, "Board summary
  (PDF)" gives the short version: the summary, how many findings are fixed and
  open, and why each open one matters. "Download PDF" is the full report.
- **New sign-ins.** We email you when your account is signed in to from a browser
  we haven't seen you use before, with when and which browser. You'll also get one
  after clearing your browser's data or using a private window.
- **Where you're signed in.** Account lists each browser you're signed in on.
  Sign out one, or everything but the one you're using. It loses access straight
  away.
- **Two-factor sign-in for a team.** The owner can require it from a date:
  straight away, or in 7, 14 or 30 days. After that, a member without an
  authenticator can't see the team's scans and reports until they set one up.
  Their own account isn't affected. The owner needs two-factor sign-in first.
- **Who can join a team.** The owner can list the email domains the team takes
  people from, such as example.com. Nobody else can be invited, even by an admin,
  and an invitation already sent to another address stops working. Each domain
  is exact: example.com doesn't cover mail.example.com. People already on the
  team stay until they are removed.
- **Team access review.** On Account, the owner can go through everyone on the
  team: their role, whether they use two-factor sign-in, and the day they were
  last here. Tick each person who still needs access, after removing or changing
  anyone who doesn't, then confirm. The activity log keeps who was confirmed and
  when for 12 months, and can be downloaded for an auditor. We can remind you
  every 3, 6 or 12 months.

### 3.8 Content

An auto-generated daily security blog and a separate weekly newsletter,
both grounded in real, current events (CISA's KEV catalog, recent
high-severity CVEs from NVD, established security-news RSS feeds) — never
fabricated content, and never one replacing the other.

### 3.9 Admin panel

Cross-customer overview, scan/customer management, audit log, blog post
management — gated behind `is_admin`, server-side.

---

## 4. Key workflows

### 4.1 New customer, free scan

1. Visit the homepage, enter a domain, accept the terms and sign up (magic
   link or Google).
2. Submit a scan → prove domain ownership (DNS TXT record or a file
   upload) — this is required before any scan actually runs, so the
   platform never scans a domain the caller doesn't control.
3. Scan queues, completes in roughly a minute, dashboard shows the scored
   report with every finding's detail + remediation. If a WAF or firewall
   might block us, allowlist our scanner address first: `/trust` ("Where our
   scans come from") lists it once there is one. **There is no fixed address
   yet**: it is built (`scan_static_egress_ip` in
   `azure/terraform/scan-workers.tf`) but off to save its ~$37/month, and the
   owner switches it on when a customer needs it. Until then scans come from
   shared cloud addresses that change, which can't usefully be allowlisted.
4. Free tier is exhausted after that one scan — the dashboard's upsell
   prompts a plan upgrade for recurring scanning.

### 4.2 Paying customer, ongoing monitoring

1. Subscribe (Basic/Pro/Agency) via Stripe Checkout.
2. Prove a site is yours (Assets → Verify domain ownership), before or after
   paying. Once it is both proved and paid for it joins your monitored sites by
   itself, up to your plan's limit, and its first scheduled scan starts within a
   day. A site you remove stays removed unless its proof lapses and you prove it
   again. Lookout is different: its sites are agreed on the onboarding call,
   then added under Monitored sites.
3. Scheduled scans run automatically. The Overview says so if a monitored site
   has no current proof, because it isn't being scanned. A change since the last scan
   triggers a critical-alert email and, if configured, a Slack/Teams post.
4. Re-scan after fixing something → the report shows it under "Fixed,"
   not just a fresh, unrelated finding list.

### 4.3 Developer, connect a repo for dependency scanning

1. Install the Hebrides Cyber GitHub App on the repo (or add the bot as a
   collaborator, on deployments still using the PAT fallback).
2. Connect the repo in Account settings — access is verified against the
   real GitHub API before the connection is saved.
3. Scheduled scans now also run Gitleaks, dependency-manifest scanning
   (npm, pip, Composer, Go, Maven), and Dockerfile base-image checks against
   that repo.
4. From a finding, request an automated remediation PR — for a safe
   dependency bump, it lands as a real PR with the version already changed.

### 4.4 Agency, managing multiple clients

1. Add each client site as a monitored target.
2. Optionally give each site a sign-in, so scans also check the pages and API
   endpoints behind it.
3. Configure Slack and/or Teams webhooks so the team sees alerts where
   they already work; connect Jira or Linear so a finding becomes a
   trackable ticket with one click.
4. Generate a white-labelled PDF report to hand to the client, with the
   agency's own logo instead of Hebrides Cyber's.
5. When a client leaves, open **Clients → Hand over**. Download their
   findings and scans as spreadsheets to give them, then stop monitoring
   their sites and archive them in one step. Archiving alone doesn't stop the
   scans; the Archived list names any site that is still monitored. Their past
   scans and findings stay in your account. Uptime checks in your own
   UptimeRobot account are yours to stop there.

### 4.5 Developer, CI integration

1. Create an API key in Account settings and choose when it stops working. We
   email you 14 days before it does, so you can put a new one in your build.
2. Add the packaged GitHub Action to a workflow, pointing at a staging or
   production URL, with a `fail-on` severity threshold.
3. Every PR runs a scan; the Action fails the build only on **newly
   introduced** findings at or above that threshold — not the whole
   existing backlog, which would red-line the first run and get the check
   disabled the same day.

### 4.6 Finding → fix, one specific issue

1. Open a scan report, find an issue (say, a missing CSP header).
2. Read the static remediation — concrete nginx/Next.js/Azure snippets.
3. Optionally: click "Get an AI-tailored fix" for stack-specific guidance,
   "Create ticket" to open a Jira/Linear issue, or request a remediation
   PR if it's dependency-related.
4. Push the fix, then click "Check it's fixed" on that finding (see §3.4) for an
   answer the same day, or just re-scan to confirm it clears on the next full pass.

### 4.6a Triage a finding you won't fix (accept, false positive, snooze)

Not every finding is one you'll fix this week. On the scan report, every open
finding has **Mark as…**:

- **Accepted / authorised** — you know about it and accept it (or, for a
  third-party script, you've authorised it). Still counts towards your score:
  the risk is real.
- **False positive** — not a real issue on your site. From the next scan it
  no longer counts towards your score.
- **Snooze 7 / 30 / 90 days** — not now. Still counts towards your score, and
  comes back by itself when the snooze ends.

A reason is always required, and every decision is recorded in the audit log
with who made it. Triaged findings move into a collapsed **Triaged** group
under the findings list (with the reason, who, when and any expiry), drop out
of the open counts, remediation SLAs and alerts, and don't fail the GitHub
Action. The decision is per site, not per scan — it applies to every later
scan of that site until it expires or you click **Undo**. Triage pauses SLA
tracking but doesn't extend the deadline: a finding snoozed past its deadline
comes back overdue. Scores already recorded aren't recalculated.

For many findings at once (for example authorising a list of third-party
scripts), use `PUT /api/findings/triage` with `{ "items": [...] }` — see
`docs/API.md`.

### 4.7 Unhappy paths

What actually happens when something doesn't go to plan — per the
docs-describe-reality rule this guide follows throughout, including where
"nothing happens yet" is the honest answer.

- **A scan fails.** `scans.status` moves to `'failed'`; the dashboard shows
  it as a failed row with no further detail — there's no error-message
  column on the scan itself, and (per `docs/architecture.md`'s
  Observability section) no error tracking exists yet to look one up after
  the fact. The customer's only recourse today is deleting the failed scan
  (`ScanList`'s delete button — fixed this session, see migration `015`;
  previously the delete button silently did nothing due to a missing RLS
  policy) and trying again.
- **Domain verification never completes.** No timeout, no reminder email,
  no expiry — the `verifications` row just sits with `verified_at` null
  indefinitely. DNS propagation can genuinely take minutes to hours;
  `src/lib/ownership.ts`'s own comment already flags that the dashboard
  should say so explicitly and let the customer retry, which it doesn't
  clearly do today.
- **A subscription lapses or is cancelled.** Stripe's
  `customer.subscription.deleted` webhook flips `subscriptions.status` to
  `'cancelled'`. From that point, `enqueue-scheduled-scans.ts` simply stops
  including that account's targets in future scheduled runs — no explicit
  notification, no grace-period messaging, and any Agency-only monitored
  targets stay in the database (just never scanned again) rather than
  being archived or flagged.
- **A customer asks to delete their data.** `/privacy` §7 commits to
  responding within 30 days. The customer can request it themselves from
  **Account → Request account deletion** (`AccountDeletion`, which records a
  `deletion_requests` row with a due date), or by emailing the address in
  `/privacy`. The erasure itself stays a deliberate operator step
  (`npm run account:erase`), never a web button; the admin "Erasure" tab lists
  pending requests soonest-deadline first, and `deletion-requests.yml` sends
  deadline reminders (needs `RESEND_API_KEY`, `OWNER-TODO.md` OT-02).
  `data-retention-cleanup.yml` handles scheduled retention cleanup.

---

## 5. User stories

Grouped by persona, in "as a ... I want ... so that ..." form — these are
the concrete needs each feature area above exists to satisfy.

**Free evaluator**
- As a small business owner, I want a free security scan of my website so
  that I can find out if I'm exposed before paying for anything.
- As a first-time visitor, I want the report to explain findings in plain
  English so that I don't need a security background to understand my
  own risk.

**Paying SMB customer**
- As a subscriber, I want scans to repeat automatically so that I find out
  about a new issue without remembering to check manually.
- As a non-technical site owner, I want specific fix instructions, not
  just "you have a problem," so that I (or my developer) can actually
  close the gap.
- As a customer who just fixed something, I want the next scan to
  confirm it's resolved, not just show a fresh list, so that I can trust
  the tool's signal.
- As a Basic-tier customer, I want critical-finding email alerts even
  without Slack configured, so that I hear about serious issues
  regardless of what tools I use.

**Agency**
- As an agency, I want to monitor several client sites from one account
  so that I don't need a separate login per client.
- As an agency, I want white-labelled reports so that I can hand a
  polished document to a client without my own tooling showing through.
- As an agency, I want alerts in Slack or Teams — whichever my team
  actually uses — so that a new finding doesn't get missed in an inbox.
- As an agency managing a client's logged-in admin area, I want an
  authenticated recheck of session-cookie security so that I'm not blind
  to the one thing that matters most once someone's actually signed in.
- As an agency team, I want findings to become real Jira/Linear tickets
  so that remediation work fits into how we already track work, instead
  of living only in a scan report no one revisits.

**Developer**
- As a developer, I want dependency vulnerabilities checked against the
  real manifest, not just detected client-side libraries, so that I catch
  issues in packages that never render to a browser.
- As a developer, I want a safe dependency fix to arrive as an actual pull
  request, not just a recommendation, so that fixing it is a review-and-
  merge instead of a manual chase.
- As a developer, I want CI to fail only on genuinely new issues, so that
  the check stays meaningful instead of getting disabled on day one.
- As a developer integrating via API, I want to export findings as CSV/
  JSON so that I can pipe results into my own reporting or ticketing
  system without scraping a UI.

**Admin/operator**
- As an operator, I want a cross-customer overview (plan mix, scan volume,
  MRR) so that I can see the business's health without querying the
  database directly.
- As an operator, I want to retry or cancel a specific customer's stuck
  scan so that I can resolve a support request without a database console.
- As an operator, I want every privileged action — mine or another admin's —
  recorded in an audit log so that "who changed this and when" is always
  answerable.
- As an operator, I want the admin check itself to be a single, consistently
  used piece of code rather than reimplemented per route, so that a future
  security fix to it can't silently miss a route that rolled its own check
  (see `docs/ENHANCEMENTS.md` E-08 — this was a real gap, not hypothetical).

**Everyone**
- As any customer, I want to know which of my findings actually matter
  for a real compliance framework (Cyber Essentials, OWASP, CIS), so that
  I can prioritise beyond "the tool said high severity."
- As any customer, I want a clear, honest answer about what this scanner
  *can't* detect (business logic flaws, full auth-flow testing, zero-days)
  so that I don't mistake a clean scan for a clean bill of health — see
  `/what-we-check` for the specific list.

---

## 6. What this product deliberately does not do

Worth stating plainly, since it shapes several design decisions above:

- **No destructive payloads.** Every passive check is read-only and the active-tool
  suite (nuclei/nmap/ZAP, plus Kiterunner's curated-wordlist
  API-route discovery, Gospider's crawl and httpx's one-GET-per-host live-host
  probing) only runs against ownership-verified domains and sends no payload
  intended to alter, damage or persist on your systems — it reads what is there,
  and we do not run autonomous exploitation agents.
  An opt-in "offensive readiness" mode (real attack traffic against a verified
  domain under a written per-target authorisation) exists in the code as
  groundwork, but **it is not offered**: its exploitation and
  credential-spraying tools are not configured, no plan on the pricing page
  includes it, and there is no way to turn it on from the dashboard.
- **No fabricated findings.** A check that can't evidence something
  reports nothing, rather than guessing — see `/what-we-check`'s
  "How we avoid false positives" section for the concrete mechanisms
  behind that rule.
- **No deep IDOR testing, no text message, push, security key or
  "sign in with" logins.** Authenticated scanning (a saved sign-in)
  does run a real signed-in crawl — the same page-level checks (headers,
  cookies, CSP, mixed content, SRI) across every page it can reach while
  logged in, not just the single start page — reads the site's documented API
  endpoints with the same sign-in, and has a narrow check for a
  handful of common API paths that answer without authorisation at all.
  At the end it checks it is still signed in. If the site has signed it out, the
  report says so instead of showing a clean result.
  It does not test whether one logged-in user can reach another user's
  specific data (classic IDOR).
  Not a substitute for a manual penetration test.
- **No full code review.** Source code analysis of a connected repository
  (scheduled scans only) is pattern-based SAST: ~35 high-precision rules
  for JavaScript/TypeScript, Python and PHP that look for request data
  flowing into dangerous calls (SQL, eval, shell, deserialisation, include,
  redirects) plus a few insecure settings (TLS verification off, debug mode
  on, unverified JWTs). It can't follow validation into other files, judge
  business logic or access control, or tell whether a route is reachable,
  and a clean result is not proof the code is secure. Test folders,
  dependencies and build output are skipped.
- **Cloud IAM auditing is AWS only.** Cloud posture covers public storage,
  storage TLS/HTTPS/encryption config and the AWS IAM account password policy
  (§3.6a). On AWS, a Prowler-based check also reviews IAM policies for
  privilege escalation, administrator-equivalent grants and missing MFA,
  through a read-only role you create (`docs/AWS-IAM-POSTURE.md`). It has not
  yet been verified against a real account. Azure and GCP IAM are not
  audited.
