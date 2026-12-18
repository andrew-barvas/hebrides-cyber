# Engagement report — design

Date: 2026-12-18. Gap #1 in the private repo's `docs/EXPLOIT-MARKET-GAP-2026-12.md`.
Approved by the owner in conversation ("Yes, build it").

## Intent

At the end of an Exploit engagement the customer gets the report a security
testing buyer expects: an executive summary a manager can read, and a
technical section with, for each finding, its validation outcome, severity,
evidence, business impact, how to fix it and its retest status. It downloads
as a PDF and carries the Agency's logo and name when the customer is on
Agency. Today an engagement ends with nothing the customer can hold, which is
why this comes first: without it Exploit can't be sold.

This is delivery and reporting only. It adds no testing capability, sends
nothing to any target, and the report never contains payloads or how-to-exploit
steps: only what was found, the evidence, the impact and the fix.

## Goals

- An analyst (an admin, `users.is_admin`) drafts one report per engagement
  from that engagement's findings, edits it, previews the PDF, and publishes it.
- The customer sees the published report on their engagement page, downloads
  the PDF, and confirms they've read it.
- Agency white-labelling works as in the executive report.

## Non-goals (later gaps, not this change)

- The retest workflow itself (gap 3). Retest status is set by hand here.
- The attestation letter (gap 4), live findings during the engagement (gap 2),
  customer questions on findings (gap 8), Word export, several report versions
  per engagement.

## Anti-goals (would be a failure even if it works)

- Any payload, exploit string or step-by-step attack text in the report.
- A draft, or another customer's report, ever visible to a customer.
- Wording that claims a certification or an audit.
- "Hebrides Cyber" appearing in a white-labelled report.

## Constraints

- `hebridescyber-app/CLAUDE.md`: the four-command gate, coverage floors only
  go up, one gap-free idempotent migration (the next free number is **106**),
  RLS tests for every new table, `respondInternalError` on customer routes
  (admin routes keep raw error text, rule 31), audit actions
  `"<resource>.<verb>"`, CRLF working files, no real Supabase in e2e.
- API-route PDFs use `htmlPdf.ts` (pdf-lib, no browser; it supports https
  logos and data-URI images). Not `reportPdf.ts`.
- Nothing links findings to an engagement. "This engagement's findings" are
  collected from the data instead (below).

## Approaches considered

1. **Mirror Lookout reports (chosen).** Two new tables, like migration 075, a
   draft built from findings and then edited by the analyst, and the same
   draft → published → acknowledged states. It's a proven pattern in this
   codebase (`lookoutReports.ts`, `lookoutReportPdf.ts`, the admin and
   customer routes), so it's low risk and reviewers already know its shape.
2. **Render live from scan data, with no report tables.** Less to build, but
   there's nowhere to keep the analyst's outcome, impact, fix or retest
   status, and the report would change under the customer after publishing.
   Ruled out.
3. **Reuse the `lookout_reports` tables with an engagement column.** Saves a
   migration, but Lookout's fields (period, fix owner) don't fit, while the
   engagement fields (outcome, evidence, remediation, attack references,
   retest) would sit unused for Lookout. That mixes two products' rules in one
   table. Ruled out.

## The design

### Data (migration `106_engagement_reports.sql`)

`engagement_reports`, one per engagement:

- `id` uuid primary key
- `engagement_id` uuid, unique, references `engagements(id)` on delete cascade
- `owner` uuid, references `auth.users(id)` on delete cascade. This is the
  engagement's owner, denormalised so ownership checks are one read.
- `status`: `draft` | `published` | `acknowledged`, default `draft`
- `summary` text, at most 20000 characters (the executive summary)
- `created_by`
- `created_at`, `updated_at`, `published_at`
- `acknowledged_at`, `acknowledged_by`

`engagement_report_items`, one per finding:

- `id`, and `report_id`, which cascades on delete
- `host`, `check_id`, `severity` (critical/high/medium/low/info), `title`
- `included` (boolean) and `priority` (≥ 1)
- `outcome`: `confirmed` | `not_confirmed` | `not_tested` | `false_positive`
- `exploitability_band`: nullable, a snapshot of the band at draft time
- `evidence` (≤ 4000), `business_impact` (≤ 2000), `remediation` (≤ 6000),
  `analyst_note` (≤ 5000)
- `attack_refs` jsonb, default `[]`, a snapshot of `[{ id, name }]`
- `retest_status`: `not_retested` | `fixed` | `still_present`, default
  `not_retested`; `retested_at` is nullable
- `scan_id`, references `scans` on delete set null. This is the scan the
  finding was taken from.
- `found_at` timestamptz: that scan's time
- `unique (report_id, host, check_id)`

RLS is on with no policies, as in 075: only the service role reads or writes.
Admins go through `/api/admin/...` and customers through
`/api/engagements/[id]/report...`, and both check ownership or admin.
`tests/db/rls.db.test.ts` gains a block like the `lookout_reports` one, and
`docs/DATA-MODEL.md` lists both tables.

The draft copies (snapshots) each finding's evidence, fix and references, so
a published report doesn't change when later scans run.

### Collecting the engagement's findings (`src/lib/engagementReports.ts`)

Three inputs:

- the engagement's **included, not removed** scope hosts
  (`engagement_scope_hosts.included = true and removed_at is null`);
- the **completed scans** owned by the engagement's owner whose `created_at`
  falls inside `[window_start, window_end]`, matched to a host with `hostOf`;
- those scans' `scan_results.results->findings`, plus the matching
  non-superseded `exploitability_assessments` rows for the band.

How they're combined:

- Findings are de-duplicated by (host, checkId), keeping the latest scan's copy.
- Findings without a checkId are skipped: they can't be told apart across scans.
- If the engagement has no window, drafting is refused with a 409 and a plain
  message.

Drafting can start once the engagement is `in_window`, `reported`, `closed`
or `aborted`. Anything earlier gets a 409, because nothing has been tested yet.

The pure functions are unit-tested without Supabase:

- `collectEngagementFindings(...)`
- `rankFindings(...)`: by band (reproduced, likely, plausible, theoretical,
  not exploitable as observed, then no band), then by severity, then by host
- `draftItems(...)`

Draft defaults *(builder's call, marked)*:

- **Included:** non-`info` findings are included; `info` findings are listed
  but not included.
- **Outcome:** band `reproduced` → `confirmed`; band
  `not_exploitable_as_observed` → `not_confirmed`; everything else →
  `not_tested`. The analyst sets the real outcome.
- **Text fields:** `evidence` is the finding's `detail` cut to 2000 characters.
  It's text the customer already sees in their own scan report, so drafting
  exposes nothing new, and the analyst edits it. `remediation` comes from the
  finding's `remediation`. `attack_refs` comes from
  `getAttackRefs(checkId)` → `{ id, name }`.
- **Limit:** at most 200 items. The rest are dropped, and the draft response
  says how many were dropped.

`summary` is pre-filled with one factual sentence: the counts by severity and
the hosts in scope. The analyst rewrites it.

### Rules

- Admins write and customers read. The admin-side status changes reuse
  `canTransition` from `lookoutReports.ts`:
  - draft → published;
  - published → draft, to correct a report until it is acknowledged;
  - published → acknowledged, by the customer only.

  An acknowledged report is frozen (409 on edit).
- **Publish needs the engagement to be `reported`, `closed` or `aborted`.**
  Otherwise it's a 409 that says why.
- Re-drafting: `POST` with `replace: true` rebuilds a **draft** report's items
  from current data. A published or acknowledged report can't be replaced.
- Audit events:
  - `engagement_report.created`
  - `engagement_report.redrafted`
  - `engagement_report.published`
  - `engagement_report.unpublished`
  - `engagement_report.acknowledged`

  Metadata holds the engagement id and item counts, never hostnames, because
  Actions logs are public.

### Routes

Admin (`requireAdmin`; raw error text allowed):

- `GET  /api/admin/engagement-reports?engagementId=` → `{ report, items }`,
  or `{ report: null }`
- `POST /api/admin/engagement-reports` `{ engagementId, replace? }` → 201 with
  `{ report, items, dropped }`
- `PATCH /api/admin/engagement-reports/[id]` accepts:
  - `{ summary?, status?, items?: [...] }`
  - each item is `{ id, included?, priority?, outcome?, evidence?,
    business_impact?, remediation?, analyst_note?, retest_status?,
    retested_at? }`
  - the same zod limits as the columns; at most 200 items
- `GET /api/admin/engagement-report-pdf?id=` previews the PDF, drafts
  included and marked DRAFT; `&format=html` returns the HTML.

Customer (session only, like `GET /api/engagements/[id]`; `respondInternalError`):

- `GET /api/engagements/[id]/report` → `{ report, items }` for the owner.
  Only included items are returned, in priority order. A draft, or no report
  at all, gives 404; so does someone else's engagement.
- `POST /api/engagements/[id]/report` `{ action: "acknowledge" }`: the owner
  only, and only once.
- `GET /api/engagements/[id]/report-pdf`: the same rules, returning the PDF.

### PDF (`src/lib/engagementReportPdf.ts`)

`renderEngagementReportHtml(input)` is pure, escapes everything through
`escapeHtml`, and works within `htmlPdf.ts`'s supported subset. Its sections:

1. **Head:**
   - brand name and logo (Agency branding), or "Hebrides Cyber";
   - "Security testing report", the engagement reference and customer name;
   - the testing window, published date and generated date;
   - a DRAFT banner on drafts.
2. **Executive summary:** the analyst's paragraphs.
3. **At a glance:** a table of included findings by severity × outcome, and
   the number fixed on retest.
4. **Scope and rules:**
   - the in-scope hosts and the out-of-scope hosts;
   - the rules-of-engagement document reference and when it was signed;
   - a line saying testing was limited to the agreed window.
5. **Findings:** one block per included item, in priority order:
   - number, severity badge, title and host;
   - outcome, exploitability band (plain words) and retest status;
   - Evidence, Why it matters, How to fix, ATT&CK references (id and name),
     and the engineer's note.
6. **Footer:**
   - what the report is: the results of authorised testing within the agreed
     scope and window, a point-in-time view rather than a certification;
   - "acknowledging records that you've read it, not acceptance of any risk";
   - the MITRE attribution line (`ATTACK_ATTRIBUTION`) when any references
     are shown.

   With branding, the footer doesn't name Hebrides Cyber.

Branding follows `generate-report.ts`. It is used when the owner's
subscription grants `agency` (`subscriptionGrants`) and has a
`brand_logo_url` or `brand_name`.

### Admin UI (Engagements tab)

A **Report** panel for the selected engagement, built in its own component
file to keep `EngagementsTab.tsx` from growing:

- With no report: **Draft report** (disabled, with the reason, before
  `in_window`).
- With a report:
  - status, a summary textarea, and **Save**;
  - the item list: included, priority, outcome, retest status, and the four
    text fields, each item collapsible;
  - **Preview PDF**, **Publish** / **Back to draft**, and **Rebuild draft**,
    which only shows on drafts and asks for confirmation.

### Customer view (`/dashboard/engagements/[id]`)

A **Report** section, shown only when a published report exists. It holds:

- the published date;
- the summary;
- the counts by severity;
- a compact list of findings with outcome and retest status;
- **Download PDF**;
- **I've read this report**, which shows the acknowledged date once it's been
  pressed.

When there's no report it says nothing, apart from the existing
"reported"-state wording. It must work on mobile.

### Tests

- Unit tests:
  - collect, rank and draft;
  - transitions and the publish rule;
  - the renderer: escaping, branding on and off, DRAFT, empty states, counts,
    no "Hebrides Cyber" with branding.
- API tests for every route, mirroring the Lookout report tests:
  - access: admin, owner, other customer, API key;
  - states;
  - validation;
  - the 409s.
- A `rls.db.test.ts` block.
- An e2e test: extend the existing engagement e2e spec with a mocked
  published report on the customer page (no real Supabase).
- Docs: `docs/DATA-MODEL.md`, plus a paragraph in `docs/ARCHITECTURE-NOTES.md`.

## Calls made after the builder check (marked as the builder's calls)

1. **Which scans count.** A scan isn't tied to an engagement anywhere today.
   The worker's offensive gate knows the engagement id, but it doesn't store
   it, and an engagement's `exposure`-profile runs don't go through that gate
   at all. So the draft takes every completed scan of an in-scope host inside
   the window, and that includes the customer's own routine scans of those
   hosts. That is acceptable because:
   - they are real findings on in-scope systems found during the window;
   - the admin panel shows each item's source scan time, so the analyst can
     drop what the engagement didn't test;
   - each item's `outcome` is the analyst's own call.

   Tagging scans with an engagement id belongs to gap 2, live engagement
   findings, not here.
2. **A finding gone from a host's last scan in the window** is still listed,
   with `retest_status` left at `not_retested`. Its draft `analyst_note` says
   "Not seen in the last scan of this host on <date>.", so the analyst decides
   whether it was fixed. Nothing is marked fixed automatically.
3. **Publish guard.** Publishing is refused (409) while the executive summary
   is empty. Outcomes and evidence aren't guarded: `not_tested` is a real
   outcome, and the analyst reviews the evidence. The draft's pre-filled
   summary sentence counts as content, so the guard really applies when an
   analyst has cleared the summary.
4. **Unpublishing** is allowed until the customer acknowledges, whatever state
   the engagement is in.

## Left to the builder

The file split inside the lib, the component layout of the admin panel, and
the exact plain-words labels for bands and outcomes. Also whether the
customer page fetches the report in the same request as the engagement or
separately. A separate request is fine.
