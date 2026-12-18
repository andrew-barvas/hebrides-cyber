# Engagement Report Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An analyst drafts, edits and publishes one report per Exploit
engagement. The customer reads it, downloads the PDF and acknowledges it.

**Architecture:** This follows the Lookout report pattern (migration 075,
`lookoutReports.ts`, `lookoutReportPdf.ts`):

- two service-role-only tables;
- a pure drafting library, plus one loader;
- admin and customer Pages-Router API routes;
- a pure HTML renderer, printed by `htmlPdf.ts`;
- a React panel in the admin Engagements tab and a section on the customer's
  engagement page.

**Tech Stack:** Next.js 16 (App Router pages, Pages Router API), Supabase
(service role), zod, Vitest with node-mocks-http, Playwright e2e and pdf-lib
(through `renderHtmlPdf`).

**Spec:** `docs/superpowers/specs/2026-12-18-engagement-report-design.md`

## Global Constraints

- The migration is `sql/migrations/106_engagement_reports.sql`. It is
  idempotent (`if not exists`) and has RLS on with no policies.
- Every file is CRLF.
- Customer routes send DB errors through `respondInternalError` or
  `sendEngagementFailure`; admin routes may return the raw `error.message`.
- Audit actions:
  - `engagement_report.created`
  - `engagement_report.redrafted`
  - `engagement_report.published`
  - `engagement_report.unpublished`
  - `engagement_report.acknowledged`

  Metadata holds `{ engagement_id, items }` only, never hostnames.
- Text limits:
  - summary 20000
  - evidence 4000
  - business_impact 2000
  - remediation 6000
  - analyst_note 5000
  - at most 200 items
- Outcomes are `confirmed`, `not_confirmed`, `not_tested` and
  `false_positive`. Retest statuses are `not_retested`, `fixed` and
  `still_present`.
- Engagement states:
  - drafting is allowed in `in_window`, `reported`, `closed` and `aborted`;
  - publishing needs `reported`, `closed` or `aborted`, and a non-empty
    summary.
- No payloads and no tool names in any report copy.
- The four-command gate: lint, tsc, test:unit:coverage, npm test. Check the
  exit codes.

## Review Focus

1. **An engagement with no scans in the window, or no included hosts.** The
   draft is created with 0 items and a summary saying nothing was found, and
   the PDF shows "No findings were recorded". Tested in Tasks 2 and 4.
2. **HTML or markup in a title, evidence or analyst text.** It is escaped in
   the PDF HTML. Tested in Task 4.
3. **Non-Latin characters or emoji in analyst text.** The PDF still renders
   (`renderHtmlPdf` doesn't throw). Tested in Task 4.
4. **Two "Draft report" clicks at once.** The second gets a 409 with the
   existing report id, not a 500 (unique violation `23505`). Tested in Task 3.
5. **A host that was removed from scope, or a scan just outside the window.**
   Its findings are excluded from the draft. Tested in Task 2.

---

### Task 1: Migration 106, RLS test, data-model doc

**Files:**
- Create: `sql/migrations/106_engagement_reports.sql`
- Modify: `tests/db/rls.db.test.ts`, by adding a block after "lookout_reports and lookout_report_items"
- Modify: `docs/DATA-MODEL.md`, by listing both tables in the service-only tier next to `lookout_reports`

**Interfaces:**
- Produces: the tables `engagement_reports` and `engagement_report_items`,
  with the columns exactly as the spec's "Data" section gives them.
  - `engagement_reports.engagement_id` is unique.
  - The check constraints carry the limits and enums above.
  - Index `engagement_reports_owner_idx` is on `(owner, created_at desc)`.

- [ ] **Step 1: Write the RLS test** `describe("engagement_reports and engagement_report_items")`, which:
  - inserts as service an engagement for A, then a report
    (`engagement_id, owner`) and one item;
  - asserts that `count(asA, ...)` and `count(anon, ...)` are 0 for both
    tables;
  - asserts that an insert by A is refused.
- [ ] **Step 2: Write the migration**, with a header comment in the 075 style.
- [ ] **Step 3: Run `npm run test:db`** if `DATABASE_URL` is available
  locally. Otherwise CI's db-tests job is the check. Expected: the new block
  passes, and the migrations idempotency test passes.
- [ ] **Step 4: Commit** with the message `feat(exploit): engagement report tables (migration 106)`.

### Task 2: Drafting library

**Files:**
- Create: `src/lib/engagementReports.ts`
- Test: `src/lib/engagementReports.test.ts`

**Interfaces:**
- Produces:
  - `ENGAGEMENT_OUTCOMES`, `RETEST_STATUSES` (`as const`), and the types
    `EngagementOutcome` and `RetestStatus`.
  - `MAX_REPORT_ITEMS = 200` and `EVIDENCE_DRAFT_CHARS = 2000`.
  - `type ReportScan = { id: string; host: string; createdAt: string; findings: Array<{ checkId?: string; severity?: string; title?: string; detail?: string; remediation?: string; exploitabilityAssessment?: { band?: string } }> }`
  - `type CollectedFinding = { host: string; checkId: string; severity: FindingSeverity; title: string; detail: string; remediation: string; scanId: string; foundAt: string; band: string | null; hostLastScanAt: string; inHostLastScan: boolean }`
  - `collectEngagementFindings(scans: ReportScan[], includedHosts: ReadonlySet<string>): CollectedFinding[]`
    - It skips findings without a `checkId` and scans whose host isn't
      included.
    - It keeps the latest scan's copy for each `(host, checkId)`.
    - An unknown severity becomes `info`.
  - `rankCollected(f: CollectedFinding[]): CollectedFinding[]`
    - Band order: reproduced, likely, plausible, theoretical,
      not_exploitable_as_observed, then null.
    - Then by severity, then host, then checkId.
  - `type DraftEngagementItem = { host; check_id; severity; title; included: boolean; priority: number; outcome: EngagementOutcome; exploitability_band: string | null; evidence: string; business_impact: ""; remediation: string; analyst_note: string; attack_refs: Array<{ id: string; name: string }>; retest_status: "not_retested"; scan_id: string; found_at: string }`
  - `draftReportItems(ranked: CollectedFinding[]): { items: DraftEngagementItem[]; dropped: number }`
  - `draftReportSummary(items: DraftEngagementItem[], hostCount: number): string`
  - `canDraftReport(state: EngagementState): boolean`
  - `publishProblem(state: EngagementState, summary: string): string | null`
  - `loadEngagementFindings(admin: SupabaseClient, e: Pick<EngagementRow, "id" | "owner" | "window_start" | "window_end">): Promise<{ ok: true; findings: CollectedFinding[]; includedHosts: string[] } | { ok: false; error: string }>`
- Consumes:
  - `getAttackRefs` (`scanners/attackMap.ts`)
  - `hostOf` (`findingLifecycle.ts`)
  - `FindingSeverity`/`SEVERITIES` (`findingsView.ts`)
  - `EngagementRow`
- Builder's call: the band comes from the stored finding's
  `exploitabilityAssessment.band`. That is the same value
  `exploitability_assessments` holds, already inside `scan_results`, so it
  needs no extra query.

- [ ] **Step 1: Write the failing tests.**

  `collectEngagementFindings`:
  - keeps the latest copy;
  - drops excluded hosts and findings without a checkId;
  - sets `inHostLastScan` false when the host's last scan lacks the finding.

  `rankCollected`:
  - a reproduced/low finding ranks above a null-band/critical one.

  `draftReportItems`:
  - `info` findings have `included` false;
  - `reproduced` → `confirmed` and `not_exploitable_as_observed` →
    `not_confirmed`, everything else `not_tested`;
  - evidence is cut to 2000 characters;
  - 201 findings give 200 items and `dropped` 1;
  - priorities run 1..n;
  - a finding not in the last scan gets the note
    `Not seen in the last scan of this host on YYYY-MM-DD.`

  `draftReportSummary`:
  - 0 items → `"No findings were recorded on the 2 systems in scope during the testing window."`

  `canDraftReport`:
  - true for in_window, reported, closed and aborted; false for booked,
    scoped and authorised.

  `publishProblem`:
  - in_window gives a message;
  - reported with an empty or whitespace summary gives a message;
  - reported with a summary gives null.

  `loadEngagementFindings`, with a mocked supabase:
  - scans are queried with `gte created_at window_start`,
    `lte created_at window_end`, `eq owner` and `eq status completed`;
  - a scope host with `removed_at` set is excluded.
- [ ] **Step 2: Run** `npx vitest run src/lib/engagementReports.test.ts`. Expected: FAIL (module missing).
- [ ] **Step 3: Implement** in `src/lib/engagementReports.ts`.
  - The loader reads `engagement_scope_hosts` (`included = true`,
    `removed_at is null`), then `scans`, then
    `scan_results (scan_id, findings:results->findings)` with `.in` on the
    scan ids.
  - A window that isn't set returns `{ ok: false, error: "This engagement has no testing window set." }`.
- [ ] **Step 4: Run the tests.** Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(exploit): draft an engagement report from the window's findings`.

### Task 3: Admin API (create, read, edit)

**Files:**
- Create: `src/pages/api/admin/engagement-reports/index.ts`, which takes GET `?engagementId=` and POST `{ engagementId, replace? }`
- Create: `src/pages/api/admin/engagement-reports/[id].ts`, which takes GET and PATCH
- Test: `src/__tests__/api/admin-engagement-reports.test.ts`

**Interfaces:**
- Consumes: Task 2's API, `loadEngagement`, `requireAdmin`/`supabaseAdmin`
  (`@/lib/adminAuth`), `logAuditEvent`, `parseBody`, `isUuid`, and
  `canTransition` from `lookoutReports.ts`.
- Produces these responses:
  - GET index → `{ report: Row | null, items: ItemRow[] }`;
  - POST → 201 `{ report, items: number, dropped }`;
  - PATCH → `{ report }`.

  `ItemRow` is the item table's columns.

- [ ] **Step 1: Write the failing tests.** In the
  `admin-lookout-reports.test.ts` mock style:
  - a non-admin gets 403;
  - POST for an engagement in `scoped` gets 409;
  - POST in `reported` gets 201: the items are inserted with `report_id`,
    and the audit `engagement_report.created` carries `{ engagement_id, items }`;
  - POST when a report exists gets 409 `{ reportId }`;
  - an insert error `23505` also gets 409;
  - POST `replace: true` on a draft deletes its items, inserts new ones and
    audits `redrafted`;
  - POST `replace: true` on a published report gets 409;
  - PATCH on an acknowledged report gets 409;
  - PATCH `status: "published"` while the engagement is `in_window` gets 409;
  - PATCH `status: "published"` with an empty summary gets 409;
  - PATCH `status: "published"` when valid sets `published_at` and audits
    `published`;
  - PATCH `status: "draft"` from published clears `published_at` and audits
    `unpublished`;
  - PATCH items: an invalid `outcome` gets 400, and a valid item update
    filters by both `id` and `report_id`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement both routes.** The zod item schema matches the
  column limits. `retested_at` is `z.string().datetime().nullable().optional()`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(exploit): admin API to draft, edit and publish an engagement report`.

### Task 4: PDF renderer and admin preview

**Files:**
- Create: `src/lib/engagementReportPdf.ts`
- Create: `src/pages/api/admin/engagement-report-pdf.ts`
- Test: `src/lib/engagementReportPdf.test.ts`
- Test: `src/__tests__/api/admin-engagement-report-pdf.test.ts`

**Interfaces:**
- Produces:
  - `type EngagementPdfInput = { engagement: Pick<EngagementRow, "reference" | "customer_name" | "window_start" | "window_end" | "roe_document_ref" | "roe_signed_at">; report: { status; summary; published_at; acknowledged_at }; items: EngagementPdfItem[]; inScope: string[]; outOfScope: string[]; branding?: ReportBranding; now?: Date }`
  - `EngagementPdfItem` is the item columns minus the ids.
  - `renderEngagementReportHtml(input): string`
  - `loadEngagementReportForPdf(admin, reportId): Promise<(EngagementPdfInput & { owner: string; engagementId: string }) | null>`, which loads included items only, in priority order.
  - `loadReportBranding(admin, owner): Promise<ReportBranding | undefined>`, following the `generate-report.ts` rule with `subscriptionGrants(sub, "agency")`.
  - `engagementPdfFileName(reference: string): string` →
    `security-testing-report-<slugified reference>.pdf`.
  - `OUTCOME_LABEL`, `RETEST_LABEL` and `BAND_LABEL` as plain-word records,
    exported for the UIs.

- [ ] **Step 1: Write the failing tests.**
  - The renderer escapes `<script>` in the title, evidence and summary.
  - A draft shows "DRAFT".
  - With branding: the name and logo URL show, and "Hebrides Cyber" is
    absent anywhere.
  - Without branding: "Hebrides Cyber" shows in the head.
  - The at-a-glance table counts by severity and outcome, and gives the
    fixed-on-retest count.
  - Out-of-scope hosts are listed.
  - `ATTACK_ATTRIBUTION` shows only when some item has attack refs.
  - 0 items gives "No findings were recorded".
  - `renderHtmlPdf(renderEngagementReportHtml(input with "Zoë ✓ 漢字 🙂"))`
    resolves to bytes starting `%PDF`.
  - The route:
    - a non-admin gets 403;
    - a missing report gets 404;
    - `format=html` returns text/html;
    - otherwise it returns application/pdf, with `draft-` in the file name
      for drafts.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Style it like `lookoutReportPdf.ts`, using only
  the `htmlPdf.ts` subset.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(exploit): engagement report PDF`.

### Task 5: Customer API (read, acknowledge, PDF)

**Files:**
- Create: `src/pages/api/engagements/[id]/report.ts`, which takes GET and POST `{ action: "acknowledge" }`
- Create: `src/pages/api/engagements/[id]/report-pdf.ts`
- Test: `src/__tests__/api/engagements/engagement-report.test.ts`

**Interfaces:**
- Consumes: `authenticateApiRequest` (session only, as in
  `engagements/[id]/index.ts`), `loadEngagement`, `sendEngagementFailure`,
  `respondInternalError`, and Task 4's loaders.
- Produces: GET → `{ report: { id, status, summary, published_at, acknowledged_at }, items }`.
  The items are the included ones, in priority order, without `scan_id`.
  The analyst note is returned, because it is customer-facing as the
  "Engineer's note", as in the PDF.

- [ ] **Step 1: Write the failing tests.**
  - No caller gets 401; an API key gets 403.
  - Another owner's engagement gets 404, and so does a draft.
  - The owner gets 200, with no `scan_id` in the items.
  - Acknowledge from the owner:
    - sets `acknowledged_at`/`acknowledged_by`, using `.eq("status","published")`;
    - audits `engagement_report.acknowledged`;
    - a second acknowledge gets 409.
  - An admin who isn't the owner can GET but can't acknowledge (403).
  - A DB error gets a fixed message, with no table name.
  - The PDF route follows the same access rules and returns
    `application/pdf`.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement both routes.**
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(exploit): customers read, download and acknowledge their engagement report`.

### Task 6: Admin Report panel

**Files:**
- Create: `src/app/admin/_tabs/EngagementReportPanel.tsx`
- Modify: `src/app/admin/_tabs/EngagementsTab.tsx`, to render
  `<EngagementReportPanel engagementId state />` for the selected engagement
- Test: `src/app/admin/_tabs/EngagementReportPanel.test.tsx` (Testing Library,
  as in the existing component tests)

**Interfaces:**
- Consumes: Task 3's routes, Task 4's preview route, and `OUTCOME_LABEL`,
  `RETEST_LABEL` and `BAND_LABEL`.
- Props: `{ engagementId: string; state: EngagementState; token: string }`.
  Match how `EngagementsTab` already authenticates its fetches.

- [ ] **Step 1: Write the failing tests.**
  - With no report, "Draft report" is disabled with a reason when the state
    is `scoped`, and enabled when `reported`.
  - With a draft, editing an outcome and pressing Save sends PATCH with
    `items: [{ id, outcome }]`.
  - Publish is shown on a draft and "Back to draft" on a published report.
  - "Rebuild draft" asks for confirmation before POST `replace: true`.
  - Each item shows its source scan date (`found_at`).
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** Use `src/components/ui` primitives and themed
  classes, never `text-white`.
- [ ] **Step 4: Run.** Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(exploit): report panel in the admin Engagements tab`.

### Task 7: Customer report section and e2e

**Files:**
- Create: `src/app/dashboard/engagements/[id]/EngagementReportSection.tsx`
- Modify: `src/app/dashboard/engagements/[id]/page.tsx`, to render the section below Status
- Modify: `tests/e2e/engagement-auth.spec.ts`, or add
  `tests/e2e/engagement-report.spec.ts` following its mocking pattern
- Test: `src/app/dashboard/engagements/[id]/EngagementReportSection.test.tsx`

**Interfaces:**
- Consumes: Task 5's routes and the labels from Task 4.
- Props: `{ engagementId: string; accessToken: string }`. It fetches
  separately, and renders nothing on 404.

- [ ] **Step 1: Write the failing tests.**
  - A 404 renders nothing.
  - A published report renders:
    - the summary;
    - counts by severity;
    - an item list with outcome and retest labels;
    - a "Download PDF" button;
    - "I've read this report".
  - Pressing acknowledge sends POST, then shows "Read on <date>".
  - The e2e test, at the mobile viewport (375×812) with mocked routes,
    finds the report heading and the Download PDF button with no horizontal
    scroll.
- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement.** The PDF downloads with fetch, then a blob, then
  an object URL, because the route needs the bearer token.
- [ ] **Step 4: Run** the unit tests and
  `npx playwright test tests/e2e/engagement-report.spec.ts`. Expected: PASS.
- [ ] **Step 5: Commit** with the message `feat(exploit): engagement report on the customer's engagement page`.

### Task 8: Docs, gate, PR

**Files:**
- Modify: `docs/ARCHITECTURE-NOTES.md`, adding an "Engagement report"
  paragraph next to the Exploit and engagement paragraphs
- Modify: `docs/API.md`, if it lists engagement routes

- [ ] **Step 1: Write the docs paragraph**, covering the routes, the
  tables, the window rule and the publish rule.
- [ ] **Step 2: Run the gate:**
  - `npm run lint` (0 errors);
  - `npx tsc --noEmit` (no output);
  - `npm run test:unit:coverage` (exit 0, no `Errors` line);
  - `npm test` (exit 0).
- [ ] **Step 3: Push** the branch and open a draft PR whose body ends with
  the attribution line.
