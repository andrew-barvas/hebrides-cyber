# Finding workflow: statuses, comments and the board

Built 2026-12-14 (migration 091, ENHANCEMENTS E-81). The code is the
authority; this file explains the design and why.

- Statuses and their rules: `src/lib/findingStatus.ts` (pure, unit-tested).
- Loaders and comment rules: `src/lib/findingWork.ts`.
- Board columns: `src/lib/findingBoard.ts`.
- Routes: `PUT /api/findings/status`, `GET/POST/DELETE /api/findings/comments`,
  `GET /api/findings/history`, `GET /api/findings/board` (shapes in [`API.md`](API.md)).
- UI: `FindingWorkflow.tsx` (status form, comments, history), the Findings Explorer's
  "Status and comments" panel, and `FindingsBoard.tsx` at
  `/dashboard/findings/board`.

## 1. One vocabulary

| Status | Kind | Set by | Effect |
|---|---|---|---|
| `open` | – | nobody (the default) | In the open list, SLAs and the CI gate |
| `in_progress` | work | a person | Same as open: it is still a risk |
| `mitigated` | work | a person | Same as open: a compensating control, not a fix |
| `awaiting_validation` | work | a person | Same as open, until a scan resolves it |
| `accepted_risk` | triage | a person, with a reason | Out of the open list, SLAs and the CI gate; still scored |
| `false_positive` | triage | a person, with a reason | As above, and out of the score from the next scan |
| `not_applicable` | triage | a person, with a reason | Same as `accepted_risk` (new in 091) |
| `snoozed` | triage | a person, with a reason and an expiry | Same as `accepted_risk` until it expires |
| `resolved` | scanner | a scan only | A scan that could have seen it no longer does |

Work statuses change nothing about SLAs, scores or the CI gate on purpose. A
finding someone is working on is still a finding; only a decision with a
reason (triage) or a scan takes it out of those.

## 2. Where a status comes from

Three tables, one finding identity `(owner, target_host, check_id)`:

1. `finding_lifecycle` (043): the scanner's view. `resolved_at` set = resolved.
2. `finding_triage` (046, `not_applicable` added in 091): a decision.
3. `finding_work_status` (091): where the fix stands.

`effectiveStatus()` reads them in that order of precedence: resolved, then
active triage, then work status, then open.

A person moves a finding with `PUT /api/findings/status`, which writes one
axis and clears the other (`planStatusWrite()`): moving to a work status
deletes the triage row, moving to a triage state deletes the work row, and
`open` deletes both. So a finding has one status. The older
`/api/findings/triage` route still writes triage only; because triage outranks
a work status, that stays consistent, and undoing such a triage brings the
work status back.

## 3. The scanner and a person never undo each other

The scanner never writes `finding_triage` or `finding_work_status`, and those
rows are never deleted when a scan resolves a finding. The consequences are
tested scan by scan in `findingStatus.test.ts` ("statuses across scans"),
which runs the real `planLifecycleSync()`:

| Situation | Result |
|---|---|
| Marked awaiting validation, next scan no longer sees it | `resolved`, with `previous: awaiting_validation` on the board |
| Marked awaiting validation, next scan still sees it | Stays `awaiting_validation`, flagged `stillDetected` ("the fix may not have worked") |
| A scan whose check errored (rule 7) | Nothing changes: the lifecycle doesn't resolve what it couldn't see |
| Mitigated, resolved, then seen again (inside or outside the 7-day reopen window) | Comes back as `mitigated`, flagged `stillDetected`, never silently `open` |
| A triage decision, scans keep seeing it | The decision holds |

`stillDetected` means a scan that started after the status was set still
reported the finding (`last_seen_at > set_at`). A scan's time is when it
started, so a scan already running when the status changed doesn't count.

Nobody can set `resolved` by hand, and a resolved finding can't be moved by
hand (409 `scanner_only` / `resolved_by_scan`). The way to close a fixed
finding is "Awaiting validation", then a scan.

## 4. Allowed moves

`transitionProblem()` is the whole rule set, and the route answers from it:

- From `resolved`: refused (409).
- To `resolved`: refused (409).
- To the status it already has: refused (409 `unchanged`).
- To a triage state: needs a reason of 3 to 2,000 characters; `snoozed` needs
  an expiry within a year; others may have one (400 otherwise).
- To `open` or a work status: no expiry (400 otherwise).
- Every other move between settable statuses is allowed. Forcing a path such
  as open → in progress → awaiting validation would only add clicks for a
  person who fixed something straight away.

`from` in the request guards against two people moving the same card: if the
finding has moved since the caller loaded it, the answer is 409 `stale` with
the current status, and nothing is written.

## 5. Comments

`finding_comments` (091): plain text, 1 to 2,000 characters after trimming,
with author and time. Stored as typed (line endings normalised, invisible
control characters removed) and always rendered as React text with
`white-space: pre-wrap`, never as HTML.

- **Who reads:** the account owner and every member of their team. RLS
  enforces this for direct reads (the `kit_items` pattern from 088), and the
  API checks `callerCanView`.
- **Who writes:** the owner and the acting team roles (admin, developer),
  through the API with the service role. No client write policy exists.
- **Who deletes:** only the author, even against the account owner. A
  comment whose author has since deleted their account shows as "A former
  team member" and can no longer be deleted by anyone but the service role.
- Audited as `finding.comment_added` and `finding.comment_deleted`. Status
  changes are `finding.status_changed` with `from` and `to`.

### Files

`finding_files` (192, `src/lib/findingFiles.ts`): evidence such as a change request,
a log or a screenshot, on the same `(owner, target_host, check_id)`.

- **What is taken** goes by the content, not the name: pictures, PDFs and UTF-8
  text. Nothing that can run, and no HTML or SVG. The browser redraws a picture as
  a JPEG, which drops where it was taken; the server refuses one that still says.
- **How it is kept:** each file is sealed with its own random key in a private
  bucket, and that key is sealed with `CREDENTIALS_ENC_KEY`. A change of that key
  covers it (`secretMigration.ts`).
- **How it is given back:** only as a download, never shown in the page. We don't
  check files for viruses, and the page says so.
- **Limits:** 2 MB a file, 10 a finding, 50 MB an account. Two uploads at the same
  moment can go slightly over.
- **Who:** as for comments, but adding needs Pro or above, and the account's owner
  can delete anyone's file as well as the person who added it.
- **Leaving:** erasing an account deletes its files first. The account's data export
  lists them but doesn't hold them; they can be downloaded one by one.

### History

"Show history" under the comments (`findingHistory.ts`) puts one finding's
story in one list. Nothing new is stored: "found" and "no longer found" come from
`finding_lifecycle`, and the rest from the audit log, where each entry about a
finding names its `owner`, `host` and `check_id` (migration 135 indexes that).
A finding that comes back overwrites its `resolved_at`, so the sync writes a
`finding.reopened` entry first keeping when it was found and when it went. The
list says "No longer found by a scan", not "fixed", because that is all a scan
knows. Audit entries are deleted after 12 months, and the history says so.

## 6. The board

`/dashboard/findings/board`. Columns, left to right: Open, In progress,
Mitigated, Awaiting validation, Closed without a fix (the four triage states,
each card says which), Resolved by a scan (the last 30 days, read-only).
Cards come from the Explorer's own rows (`loadFindingsView`), so list and
board can't disagree. Each column shows its 100 most urgent cards and the
total.

**Keyboard first.** Every card has a "Move to…" button that opens the same
form the Explorer uses: a labelled select, a reason when needed, Move and
Cancel, Escape to close. After a move the result is announced in a live
region and focus returns to the card's "Move to…" button in its new column.
Dragging a card to another column (the browser's own drag and drop, no
library) is a shortcut for mouse users only; a drop on "Closed without a fix"
opens the form, because that move needs a reason.

## 7. Plans and access

Statuses, comments and the board are available on every plan, the same as
triage and assignment, which `planAccess.ts` does not gate: every account
with findings needs to track them. A team member sees a team owner's board
and comments with `?account=<owner id>` from a signed-in session; only the
acting roles can move cards or comment.

## 8. Threat Watch phase 7 shares this vocabulary

Threat Watch exposures (`THREAT-WATCH.md` §4.3) have their own state machine.
Phase 7's filters, saved views and board should map onto these statuses and
columns rather than invent a second set. `THREAT_EXPOSURE_STATUS_ALIGNMENT`
in `findingStatus.ts` is the mapping, with a test:

| Exposure status | Finding status | Board column |
|---|---|---|
| `open` | `open` | Open |
| `in_progress` | `in_progress` | In progress |
| `patched_unverified` | `awaiting_validation` | Awaiting validation |
| `risk_requested` | `open` | Open (approval pending) |
| `risk_accepted` | `accepted_risk` | Closed without a fix |
| `not_affected` | `not_applicable` | Closed without a fix |
| `verified_fixed` | `resolved` | Resolved |
| `no_longer_seen` | `resolved` | Resolved |

Two gaps, deliberately left for phase 7 to decide: exposures record a
mitigation as a row (`threat_exposure_mitigations`), not a status, so an
exposure with an active mitigation could show in the Mitigated column; and
findings have no "approval pending" state, so `risk_requested` sits in Open.
Phase 7's saved views can reuse the `status` filter values (`open`,
`in_progress`, `mitigated`, `awaiting_validation`) that `GET /api/findings`
now accepts.

## 9. Not in this change

- Saved views, tags and a timeline of status history (the audit log has the
  history; phase 7 plans saved views).
- Bulk status moves (bulk triage already exists; bulk work statuses can reuse
  `PUT /api/findings/status` in a later change).
- Notifications on comments or mentions.
