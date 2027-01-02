# Data model & tenant isolation

The **visual** companion to the authoritative per-table prose in
[`ARCHITECTURE-NOTES.md`](ARCHITECTURE-NOTES.md) ("Database schema", moved
there from `CLAUDE.md` on 2026-10-20) and the gating detail in
[`FUNCTIONALITY-MATRIX.md`](FUNCTIONALITY-MATRIX.md). This file owns the diagrams
only — it does not restate what those files say; where a table's behaviour is in
question, they are the arbiter. Canonical diagram sources:
[`diagrams/er-core.mmd`](diagrams/er-core.mmd),
[`diagrams/er-rls-tiers.mmd`](diagrams/er-rls-tiers.mmd).

82 migrations (`sql/migrations/001`–`082`, checked 2026-11-20). Every user-data
table has RLS enabled; the only bypass is server-side code using the
service-role key. Isolation is tested on real Postgres in
`tests/db/rls.db.test.ts`.

## Changes since 2026-11-14 (migrations 075–082)

| Migration | PR | Change |
|---|---|---|
| `075_lookout_reports.sql` | #242 | New `lookout_reports` (customer, period, `status` draft/published/acknowledged, summary, publish and acknowledgement times) and `lookout_report_items` (host, check_id, severity, title, `included`, `priority`, `analyst_note`, `business_impact`, `fix_owner` customer/it_supplier/hosting_provider/unknown; unique on report + host + check_id). RLS on, no policies: service role only |
| `076_workspace_connections.sql` | #243 | New `workspace_connections`: one Google Workspace refresh token per owner (sealed), scopes, connected and last-checked times. Service role only; built dark until OT-58 |
| `077_repo_connection_targets.sql` | #248 | `repo_connections.target_host`: the site a repository belongs to. Backfilled for owners with exactly one monitored site; repository findings on sites with no linked repository, and stale `sast-rules/` findings, deleted from `finding_lifecycle` |
| `078_finding_assignments.sql` | #249 | New `finding_assignments`: one assignee per (owner, target_host, check_id), with `assigned_by` and `assigned_at`. Cascades from `auth.users`. Service role only |
| `079_weekly_fix_email.sql` | #255 | `subscriptions.notify_weekly_fix` (boolean, default true) and `weekly_fix_sent_at`, `weekly_fix_host`, `weekly_fix_check_id`, `weekly_fix_title` (last week's suggestion) |
| `080_repo_link_reminder.sql` | #267 | `repo_connections.link_reminder_sent_at`: when the one "link this repository" email was sent |
| `081_drop_cve_index_tables.sql` | #268 | Drops `cve_cpe_matches`, `cve_records`, `cve_index_state` and the `replace_cve_batch` function (all from 069). The CPE → CVE index is now gzipped objects in the private Supabase Storage bucket `cve-index` (Azure Blob optional), so it no longer counts toward the database's 500 MB |
| `082_offensive_authorization_expiry.sql` | #280 | Sets `expires_at = now() + 30 days` on every unrevoked `offensive_scan_authorizations` row that had none. New authorizations must carry an expiry at most 30 days out (enforced in the API) |
| `176_engagement_records.sql` | Dec 2026 | Engagement edits in one transaction each, with a version an approval must name; everyone who edited an engagement or report since it was last approved; the terms a customer agreed to (`offensive_scan_authorizations.agreed`); published report versions can't be deleted by themselves; staff ids, approval columns and re-check plans hidden from accounts |
| `185_scope_additions.sql` | Dec 2026 | Adding a system to a running test: `engagement_scope_requests` (asked, signed, approved), `engagement_scope_versions` (the whole scope after each change, kept as written) and `engagement_scope_hosts.joined_at`, with one function for each step. Both tables are service role only |
| `188_notices.sql` | Dec 2026 | New `notices`: one row for each person an alert was sent to, for the Notices page. Service role only |
| `194_engagement_speed_limit.sql` | Dec 2026 | A speed limit for a test: `engagements.max_requests_per_second` (1 to 50, or none), changed only through `set_engagement_speed_limit()`, and `speed_checks_not_run`, the checks left out to keep to it. |
| `207_finding_tickets.sql` | Dec 2026 | Tickets that follow a test finding: the customer's choice in `engagements.auto_tickets`, and on `engagement_finding_work` who is making the ticket, when the tracker last refused it, when it was last seen open, when it was closed and which retest result was added. Service role only |
| `213_rule_out_findings.sql` | Jan 2027 | Ruling out a test finding: the status `ruled_out` on `engagement_findings`, with why, our note, who suggested, decided and agreed, and the worst severity it has ever had (a trigger). `engagement_reports.scanner_results`: what became of every scanner result, saved when the report is published. Service role only |
| `215_engagement_quotes.sql` | Jan 2027 | New `engagement_quotes`: each price sent for a requested test, and the customer's answer. One can wait for an answer at a time, and an accepted one must say who accepted it and when. Service role only |
| `217_watch_fixed_findings.sql` | Jan 2027 | `engagement_findings.watch_check_id`: the regular scan check for the same weakness as a test finding written by hand, so the customer hears if it comes back. Service role only |

## Device agent tables (migration 086, P1-5)

| Table | What | Access |
|---|---|---|
| `agent_devices` | One enrolled device: owner, name, `token_hash` (SHA-256 hex, unique) and `token_prefix`, `revoked_at`, `quiet_notified_for` (migration 148: the silence its owner has been emailed about), what it last reported about itself (hostname, OS, agent version, `last_seen_at`), `pending_first_seen` (update id to the day this device first reported it, for sources with no release date), `patch_status` (`never_reported`/`passes`/`at_risk`/`fails`/`unknown`), `evaluation` and `last_match` (jsonb) and `matched_at`; `posture` (jsonb, migration 178: security settings, disk space, waiting restart and open ports from the last report) and `posture_told` (the problems its owner has been emailed about) | Service role only (RLS on, no policies). Owners go through `/api/agent/devices`; agents through `/api/agent/inventory` |
| `agent_retired_tokens` | SHA-256 hashes of tokens a device has replaced (migration 127), kept 90 days, so one used again is noticed. `agent_devices` holds the current token's `token_issued_at` and `token_expires_at`, the one handed out but not used yet (`next_token_*`) and `token_reused_at` | Service role only |
| `agent_inventories` | The validated reports, the newest 10 per device (the API deletes older ones), with `received_at` and `collected_at` | Service role only |
| `agent_device_days` | One row per device per day (migration 157): its status that day and how many updates were overdue or due, with no software names or hostname. A trigger on `agent_devices` writes it, so every route that updates a device is covered. `agent_device_history()` counts the account's devices by status for each day; an answer lasts seven days. Kept 13 months | Service role only |

All cascade from `auth.users`, so account erasure removes them.

## Questionnaire tables (migration 087)

| Table | What | Access |
|---|---|---|
| `questionnaires` | One uploaded security questionnaire: owner, `name` (the file name), `source_format` (`xlsx`/`csv`), `sheet_name`, the original `headers` and `rows` (jsonb, kept so the export returns them unchanged, capped at 3 MB) and `question_column` | Owner reads; team members read their owner's (read-only). Writes service role only, through `/api/questionnaires` |
| `questionnaire_answers` | One drafted answer per question row: `row_index` (unique per questionnaire), `question`, `topic`, `draft_answer` (the rule-based draft), `answer` (current wording), `evidence` (jsonb citations with source and date), `confidence` (`high`/`medium`/`low`/`none`), `status` (`draft`/`needs_answer`/`accepted`/`rejected`), `edited`, `ai_checked`, `ai_worded`, `reused_from` (an earlier accepted answer), `decided_by`, `decided_at` | Same as `questionnaires`. Accepted answers are reused for similar later questions (`questionnaire_answers_reuse_idx`) |

Both cascade from `auth.users` (and answers from their questionnaire), so account erasure removes them.

## Kit Watch (migration 088, P-01)

| Table | What | Access |
|---|---|---|
| `kit_items` | One declared item of office kit: owner, `catalogue_id` (an entry in `src/lib/kitWatch/catalogue.ts`; null for a free-text "other" until mapped) or `other_name`, `label`, `model`, `version`, `quantity`, `notes`, `version_updated_at`, the latest check (`check_status`: `pending`/`checked`/`version_needed`/`model_unknown`/`not_checked`/`error`, `check_note`, `checked_at`), the end-of-life verdict (`eol` jsonb) and `eol_notified_at` | Owner reads; team members read their owner's (read-only). Writes service role only, through `/api/kit-watch` and the 6-hourly job |
| `emerging_threat_alerts` (045, extended) | Gains `kit_item_id` (cascade), so a KEV match on a kit item uses the same ledger as a website's (`target_host` = `kit:<item id>`), and the patch evidence: `patched_on`, `resolution_note`, `resolved_at`, `resolved_by`, and `cleared_at` (set when a completed check finds the item's new version out of range) | Owner reads; team members now read their owner's too. Writes service role only |

`kit_items` cascades from `auth.users`, and its alerts from the item, so account erasure removes them.

## KEV-speed rechecks (migration 098, E-79)

| Table | What | Access |
|---|---|---|
| `exposure_rechecks` | One same-day recheck of one host: owner, `target_url`, `target_host`, `reason` (`kev`; `threat_check` is allowed but unused), `status` (`queued`/`completed`/`failed`), `scan_job_id` (unique, set null if the job is deleted), its `scan_id` (set before the scan runs), `note`, `requested_at`, `completed_at`. At most one `queued` row per (owner, host, reason) | Owner reads; team members read their owner's. Writes service role only (the 6-hourly job and the scan worker) |
| `kev_alerts` | The out-of-band alert ledger, unique per (owner, CVE): the `hosts` named, CISA's `vulnerability_name`, `kev_date_added`, `ransomware`, `claimed_at` (the one sender's claim) and `notified_at` (stamped after delivery) | Owner reads; team members read their owner's. Writes service role only |
| `emerging_threat_alerts` (045, extended again) | Gains `recheck_id`, `recheck_status` (`queued`/`confirmed`/`cleared`/`unverified`), `rechecked_at`, and the match the recheck re-evaluates: `match_tech`, `match_reason`, `match_ranges` (jsonb) | Unchanged |

Both new tables cascade from `auth.users`, so account erasure removes them.

## Version reads (migration 100)

| Table | What | Access |
|---|---|---|
| `version_reads` | What a recheck ("Check it's fixed" or a KEV recheck) read: `scan_id` (primary key), owner, `evidence` (the versions, in the shape of `scan_results.results`), `read_at`. Kept 12 months | None: service role only |
| `scans` (001, extended) | `status` may also be `rechecked`: a finished recheck, with no `scan_results` row | Unchanged |

`version_reads` cascades from `auth.users` and from its scan.

## Phishing awareness (migration 089)

Design: [`PHISHING-AWARENESS-DESIGN.md`](PHISHING-AWARENESS-DESIGN.md) §6.4. Rules in `src/lib/phishing/`.

| Table | What | Access |
|---|---|---|
| `phishing_authorizations` | The customer's written authorisation: `authorised_by_name`/`_email`, the staff email `domains[]` it covers, `scope`, `window_start`/`window_end`, `signed_at`, `expires_at`, `revoked_at` and reason, `recorded_by` | Service role only (RLS on, no policies) |
| `phishing_templates` | One version of a simulation email: `owner` (null for our library), `family_id` + `version`, `name`, `subject`, `sender_name`, `sender_local_part` (never a domain), sanitised `body_html` and `body_text`, `lesson_clues[]`, `difficulty`, `landing` (`lesson`/`form`), `status` (`draft`/`in_review`/`approved`/`retired`), `check_results` (jsonb), `created_by`, `approved_by` (+ `sole_approver`), `reviewed_by` (our engineer). A check constraint enforces two people unless `sole_approver` | Service role only |
| `phishing_campaigns` | One send of one template version (`template_id`, `template_version`; the template can't be deleted while a campaign uses it) under an authorisation, with its window, `status` (`draft`/`scheduled`/`sending`/`paused`/`done`/`cancelled`), the aggregate `summary` kept after retention, and `training_evaluated_at` | Service role only |
| `phishing_recipients` | One person in one campaign: email, names, department, `token_hash` (SHA-256 of the signed link token; the token is never stored), `send_after`, `sent_at`, `delivery_status` | Service role only |
| `phishing_events` | `scanned`/`clicked`/`submitted`/`reported`, once per recipient and type, with a user-agent class and how a report arrived. No IP address or typed value | Service role only |
| `training_rules` | Trigger (`everyone`/`clicked`/`submitted`/`repeat`), `course_id`, `required` (needs `due_days`), `reminder_days[]`, `skip_if_reported`, the named compliance contact for escalation, `enabled` | Service role only |
| `training_assignments` | One course for one person: rule and campaign (null if by hand), `required`, `assigned_at`, `due_at`, `completed_at`, `score`, reminders, `escalated_at`, waiver (`waived_by`, `waived_at`, `waived_reason`, both or neither), `token_hash`. One open assignment per person and course | Service role only |

All cascade from `auth.users`. `cleanup-retention.ts` deletes recipients (and so events) of campaigns that ended over 12 months ago, after storing the campaign summary, and training assignments closed over 12 months ago.

## Threat Watch catalogue (migration 090)

Design: [`THREAT-WATCH.md`](THREAT-WATCH.md) §5. Code in `src/lib/threatWatch/`.

| Table | What | Access |
|---|---|---|
| `threats` | One major threat: `slug`, `name`, `status` (`draft`/`published`/`retired`), `severity`, the plain-English text, `blog_slug`, `disclosed_at`, `published_at`, `retired_at`, `current_version` (a published threat must have one), `origin` (`kev_auto`/`curated`) | Signed-in users read published rows. Writes service role only |
| `threat_cves` | A threat's CVEs (unique per threat) with the live intel the job refreshes: KEV date and ransomware flag, EPSS and percentile, `public_exploit_seen_at` | Readable while the threat is published (`threat_is_published()`, `SECURITY DEFINER`) |
| `threat_versions` | The immutable snapshot customers see (`snapshot` jsonb, `change_note`, `published_by`). An UPDATE raises | Readable while the threat is published |
| `threat_guidance` / `threat_sources` | Fix and after-patch steps; vendor, CISA, NCSC, NVD and blog sources (https only) | Readable while the threat is published |
| `threat_match_rules` / `threat_safe_checks` | Rules for the phase 2 engine; allowlisted safe checks | Service role only |
| `threat_advisory_facts` (102; NVD and `vendor`, 161) | What each vendor advisory, or NVD's record of it, says about a CVE, for the curator and the automatic list on `/threats`: title (110), score, vector, exploitation status, affected products, updates. One row per CVE and feed | Service role only |
| `exploited_vulnerabilities` (110) | CISA's KEV additions since 2026-12-15, for the automatic list on `/threats`: vendor, product, CISA's description, date added, ransomware use, vendor links. Never shown on a customer's board | Service role only |

None of these hold customer data, so erasure doesn't touch them.

## Finding workflow (migration 091)

Design: [`FINDING-WORKFLOW.md`](FINDING-WORKFLOW.md). Rules in `src/lib/findingStatus.ts`.

| Table or change | What | Access |
|---|---|---|
| `finding_triage.state` | Gains `not_applicable` (the CHECK is replaced) | Unchanged: owner read, service-role write |
| `finding_work_status` | Where the fix stands for an open finding: `status` (`in_progress`, `mitigated`, `awaiting_validation`), `set_by`, `set_at`. One row per (owner, target_host, check_id); no row = open. Never written by the scanner | Service role only (RLS on, no policies) |
| `finding_comments` | Plain-text notes on a finding: `author` (null once the author's account is deleted), `body` (1–2000 characters after trimming), `created_at` | Owner and their team members read (RLS); writes and deletes service role only, through `/api/findings/comments` |
| `finding_files` (192) | Files attached to a finding: `name`, `content_type`, `size_bytes`, `sha256`, `added_by`, and where the sealed file is (`object_key`, `key_sealed`). The file itself is in the private bucket `finding-files` | Service role only, through `/api/findings/files` |

All cascade from `auth.users` with the owner.

## Threat Watch exposures (migrations 092, 093)

Design: [`THREAT-WATCH.md`](THREAT-WATCH.md) §4.2, §4.3, §10. Written only by `src/scripts/run-threat-watch.ts` (service role).

| Table | What | Access |
|---|---|---|
| `threat_assets` | Anything the engine can assess for an account: `kind` (`web_host`/`service`/`device`/`kit_item`), `asset_key` (unique per owner and kind), `label`, the compact `facts` last evaluated and `facts_hash`, `last_seen_at`, and `register_asset_id`, the `assets` row it is about (a service's is its website's) | The account and its team read (`caller_can_view_owner()`, `SECURITY DEFINER`). No client writes |
| `threat_exposures` | One row per owner, threat and asset: `verdict` (set only by the engine), `confidence`, `reason`, `evidence`, `evidence_hash`, `catalogue_version`, `status` (null until first affected), `check_error` (the last failed check while the verdict was kept), timers for phase 5 | The account and its team read. No client writes |
| `threat_exposure_events` | Append-only history: verdict and status changes, failed and recovered checks. An UPDATE raises | The account and its team read |
| `threat_owner_summaries` | Per owner and threat: exposed, possibly, not_seen, error, fixed, check_failed counts for the board | The account and its team read |
| `threat_eval_jobs` | The evaluation queue (`owner` and `threat_version` jobs, unique `job_key`), claimed by `claim_threat_eval_jobs()` | Service role only |
| `threat_watch_runs` | When each scheduled job last succeeded: the catch-up and staleness watermark | Service role only |

All cascade from `auth.users` (exposures also from `threats` and `threat_assets`). `cleanup-retention.ts` deletes finished jobs after 14 days and closed exposures (with their history) 12 months after closing.

## Threat Watch fix tracker (migration 097)

Design: [`THREAT-WATCH.md`](THREAT-WATCH.md) §3.4, §3.5, §5.5, §6.3. Written by the service role only.

| Table | What | Access |
|---|---|---|
| `threat_risk_acceptances` | Requests to accept a risk: who asked, why and until when; who decided; `self_approved`; `expires_at` (90 days at most). One undecided request per exposure. Rows stay after the acceptance ends | The account and its team read. No client writes |
| `threat_checklist_progress` | "After you patch" steps ticked for an exposure, with the step's wording, who and when | The account and its team read. No client writes |
| `threat_rechecks` | "Check it's fixed" requests: the asset, its allowlisted `checks`, the `scan_job_id` that runs them and the `outcome` (`fixed`, `still_affected`, `not_seen`, `couldnt_check`). One open per asset | The account and its team read. No client writes |

All cascade from `threat_exposures`.

## Threat Watch deadline reminders and notes (migrations 197, 198)

Written by the service role only.

| Table | What | Access |
|---|---|---|
| `threat_exposures` (197, extended) | Which fix deadline, and which end of an accepted risk, the account has been told about, so each date is told once per stage | Unchanged |
| `threat_exposure_notes` | What people wrote about one exposure: author, words (2,000 characters at most), when. Its author can delete it. Goes with the exposure | The account and its team read. No client writes |

## Exploit: findings, pauses, retests and reminders (migrations 196, 199, 200, 210)

| Table | What | Access |
|---|---|---|
| `engagement_findings` (196, extended) | `cve_ids`: the CVEs a finding is about. The key that joins it to Threat Watch, with the host | Unchanged |
| `engagement_findings` (213, extended) | `ruled_out`: dismissed with a reason before the customer was shown it, so its evidence isn't recorded as shown | Unchanged |
| `engagements` (199, extended) | `customer_paused_at`, `team_paused_at` and a reason for each. While either is set, nothing may be tested | Unchanged |
| `engagement_retests` (200, extended) | `planned_for`: when we plan to test again, never after the customer's permission ends | Unchanged |
| `engagement_retest_items`, `engagement_report_items` (200, extended) | Two more results: `partly_fixed` and `could_not_retest`. Only `fixed` counts as fixed. `prior_status` and `prior_at` on a retest's item keep what stood before it, for when it couldn't look | Unchanged |
| `engagement_alerts` (210, extended) | Six reminders as well as the alerts. `subject` is the date each is about, so it goes once | Unchanged |

## Threat Watch views, tags and mitigations (migration 101)

Design: [`THREAT-WATCH.md`](THREAT-WATCH.md) §3.8, §4.5 and [`ASSET-REGISTER.md`](ASSET-REGISTER.md) §5.2, §6.5. Written by the service role only.

| Table | What | Access |
|---|---|---|
| `account_tags` | The one tag vocabulary per account: unique name, 200 at most | The account and its team read. No client writes |
| `asset_tags` | Which register assets (`assets`) carry which tags, 20 at most each | As the asset: a device's are the account owner's alone. No client writes |
| `saved_views` | A person's saved filters, sort, grouping and columns. `scope` says for which page (only `threat_exposures` so far); `shared` with the team or personal; one default each | A personal view: its maker only. A shared one: the account and its team. No client writes |
| `threat_exposure_mitigations` | Compensating controls on an exposure, with who and when. Removing one keeps the row | The account and its team read. No client writes |
| `threat_exposures` (092, extended) | Gains `priority` (0 to 100) and `priority_reason` | Unchanged |
| `threat_risk_acceptances` (097, extended) | Gains `kind` (`accept_risk`, or `not_affected` for phase 7b) | Unchanged |
| `scheduled_reports` (extended) | Gains `kind` (`scan` by default), `threat_view_id` and `sections`, for phase 7b. Migration 170 adds kind `client` and `client_id`: one a client, deleted with it, and the key on (client, owner) stops it naming another account's | Unchanged |

`threat_exposure_matches()`, `threat_exposure_page()` and `threat_exposure_groups()` are the list's queries, for the service role only. `cleanup-retention.ts` deletes a personal view once its maker's login is gone.

## Threat Watch alerting (migration 094)

Design: [`THREAT-WATCH.md`](THREAT-WATCH.md) §7, §8, §9. Written by the service role only.

| Table / column | What | Access |
|---|---|---|
| `threat_alert_routes` | One row per account: channels per route (`urgent`, `exposed`, `possibly`), extra email recipients from the team, escalation hours, and whether to send change alerts (`change_alerts`, 123) and whether to email the person responsible for the asset (`email_responsible`, 201, off by default). No row means the defaults | The owner reads. No client writes |
| `pulse_days` (143) | One row an account a day: Pulse's counts, with null for a part that couldn't be read. No hostnames or findings | Service role only; read through `/api/pulse` |
| `software_lists` (179) | Software parts lists (SBOMs) a customer uploaded: each part's registry, name and version, how many couldn't be checked, and the last good result. `result` null means never checked; `check_failed_at` means the latest check failed. `told_flaws` holds the exploited flaws the owner has seen or been alerted to. `client_id` (190) is the agency client it is kept for: the key covers `owner` too, and deleting the client only clears it. Unique on owner and name | The owner reads; only the server writes, through `/api/threats/software` and `/api/v1/software-lists` |
| `software_flaw_statements` (186) | "This flaw doesn't affect us", for one flaw in one exact part and version of a `software_lists` row: a VEX reason, how they know, and `review_on`, the last day it holds. `exploited_when_set` is false when CISA didn't list the flaw as exploited at the time, so it lapses if CISA lists it later. Unique on list, part, version and flaw; deleted with its list | The owner reads; only the server writes, through `/api/threats/software/{id}/flaws` |
| `other_work` (209) | Who is dealing with a software part that has known flaws, or a lookalike domain: person, due date, ticket, and for a part how far they are. Service-role only. |
| `lookout_contacts` (181) | Who to contact at a Lookout customer: name, role, email, phone, `gets_reports` (emailed when a report is published) and `urgent_order` (the order we ring them; null means not on the call list, and no two share a place). At most 10 an account, checked in the route. Contacts have no access to the account | The owner reads; only the server writes, through `/api/lookout/contacts` |
| `threat_searches` (142) | A person's saved searches of the public threat list: the filters, what each has listed before, when it was last sent, and `send_to`, where it goes: email, Slack, Teams or webhooks (211) | Service role only; read and changed through `/api/threat-searches` |
| `threat_follows` (162) | What people follow on the public threat list without an account: email address, filters, the link's token, when they confirmed, and what has been listed before. Deleted when they stop, or after 7 days unconfirmed | Service role only; changed through `/api/threat-follows` |
| `threat_changes` (123) | One row per change to a published threat: a CVE's EPSS score jumped, a source changed its fix advice, or (167) it reached a new stage: exploit code public, on CISA's list, used in ransomware. Unique per threat, CVE, kind and new value | Service role only |
| `sla_policies.threat_important_days` (167) | Days to fix a threat on an asset marked high importance, 1 to 14. Null: the usual deadline | As `sla_policies` |
| `threat_change_alerts` (123) | Who was told about a change, per channel, with attempts | Service role only |
| `threat_alerts` | The dedupe ledger: unique per owner, threat, asset and verdict level (1 Possibly exposed, 2 Exposed), with the channels delivered, attempts, `notified_at`, `gave_up_at` and the escalation stamps | The owner reads. No client writes |
| `webhook_deliveries` | Queued webhook events: unique per webhook and `event_id`, `status` (`pending`/`delivering`/`succeeded`/`dead`), attempt, next attempt, last response. Claimed by `claim_webhook_deliveries()` | The owner reads. No client writes |
| `webhooks.events` | The events a webhook gets (default `scan.completed`) | As `webhooks` |
| `api_keys.scopes` | The key's scopes (`src/lib/apiScopes.ts`) | As `api_keys` |
| `api_idempotency_keys` (182) | Safe retries of `POST /api/v1/scans` (`src/lib/idempotency.ts`): a SHA-256 of the caller's `Idempotency-Key` and of the request, `state` (`running`/`done`), and the successful answer without its URL. Primary key owner, route and key hash. Cascades from `auth.users`; `cleanup-retention.ts` deletes rows after 24 hours | Service role only |
| `ce_profiles` (216) | One row per account for the Cyber Essentials page: its cloud services with whether MFA is on, the date its certificate runs out, and the last renewal email sent | The owner reads. No client writes: changed through `/api/account/ce-profile` |
| `audit_logs.owner` | The account an audit event belongs to, for the account's activity log and export. Null on many older rows | Service role only |

`cleanup-retention.ts` deletes deliveries after 30 days. A resolved exposure's ledger rows are deleted by the alert job.

## Asset register (migration 095)

Design: [`ASSET-REGISTER.md`](ASSET-REGISTER.md) §5.1. Code in `src/lib/assetRegister/`. Built behind `ASSET_REGISTER_ENABLED` (off); the sync and nightly reconcile fill these tables either way.

| Table | What | Access |
|---|---|---|
| `assets` | One asset per (`owner`, `kind`, `asset_key`): `kind` (`web_host`, `device`, `kit_item`; `service` reserved for phase 3), `label`, `display_name`, `criticality` (+ generated `criticality_rank`), `environment`, `internet_facing_derived` / `_derived_at` / `_manual` / `_note`, `status` (`active`/`unknown`/`retired`) with `status_reason` and `reappeared_at`, `responsible_user` or `responsible_name`, `notes`, `first_seen_at`, `last_seen_at`, `ownership_mark` (`ours`/`third_party`/`excluded`, websites only) with `ownership_set_at` / `_by` (migration 154), and `context_updated_at` / `_by` (set only when a person changes criticality or environment) | Owner reads; team members read the owner's, except `device` rows, which are the owner's alone. Writes service role only, through `/api/asset-register` and the sync |
| `asset_sources` | Provenance: which source saw the asset (`monitored_target`, `scan_inventory`, `easm`, `scan_finding`, `agent_device`, `kit_item`, `cloud_account`) and its id there, `source_name` (cloud accounts only), `discovered_via`, `first_linked_at`, `last_seen_at`, `removed_at` + `removed_reason` (both or neither) | Readable when the asset is (`caller_can_view_asset()`, `SECURITY DEFINER`). Writes service role only |
| `asset_events` | History: `first_seen`, `source_linked`, `source_removed`, `status_changed`, `context_changed`, `reappeared` (and phase 2/3 kinds), with `from_value`/`to_value` (≤ 200 chars), `actor` (null for the sync) and `detail` | Same as `asset_sources` |
| `asset_sync_runs` | Per (owner, source): `last_ok_at`, `last_error_at`, `error_count`, so the reconcile job alerts on the third failure in a row | Service role only (RLS on, no policies) |
| `job_clock` | The job clock (migration 132): one row per workflow with its latest turn, when it was claimed and when it was started. `claim_clock_job()` gives each turn to one caller | Service role only (RLS on, no policies) |
| `asset_list_checks` | The nightly comparison of the register with Threat Watch's list and the estate map's (migration 124): one row per (owner, day, list) with `ok`, counts, and the unexplained differences in `detail`. Kept 120 days | Service role only (RLS on, no policies) |
| `push_devices` (175) | Browsers and phones with urgent alerts on: the address and keys the browser gave us, and the sign-in that turned them on. Server only. Goes with the account, or when that sign-in ends |
| `siem_waiting` (212) | Events a customer's monitoring system didn't accept, one row a connection and event, until it does or for 7 days. Goes with the connection or the account | Service role only; the number waiting is shown by `/api/account/siem-integration` |
| `oncall_waiting` (214) | Pages PagerDuty or Opsgenie didn't accept: one row a connection and problem, with the latest thing to say about it (open or close), until it is accepted or expires (7 days for a scan finding, 1 day for Threat Watch). Goes with the connection or the account | Service role only; why paging fails is on the owner's `ticket_integrations` row |
| `chat_waiting` (220) | Slack and Teams alerts the channel didn't accept, as they would have been posted: one row a message, or one a topic such as a site being down, until it is accepted or for 3 days. Goes with the account, or when the channel is removed | Service role only; how many wait is shown by `/api/account/notification-webhooks` |
| `email_waiting` (221) | Emails our provider didn't accept: one row an email, or one a topic such as a site's latest scan, until it is accepted or for 3 days. Holds who it goes to as a user id, not an address. Goes with either account | Service role only |
| `notices` (188) | The alerts we've sent, one row a person: whose account it is about, which message (its id in `customerMessages.ts`), one line and the page to open. Never a finding's detail or an address to send to. Kept 90 days. Goes with either account | Service role only; read through `/api/notices` |
| `trials` (158) | Who has had a free trial, of which website, its last day and when we reminded them. One row an account and one a website. `start_trial()` writes it with the plan. Goes with the account | Service role only; read through `/api/account/trial` |
| `trial_sites` (160) | A SHA-256 of each website that has had a free trial, and when. No link to an account, so it outlives one: a website gets one trial a year. `start_trial()` writes it; the nightly clean-up deletes it after 365 days | Service role only |
| `clients` (166) | An agency's own list of clients: a name, whether it is archived and, from 173, `logo_url` (a file under `branding/<owner>/clients/` in the public container). A label only: gives nobody access, holds no contact details | Service role only; read and changed through `/api/clients` |
| `client_sites` (166) | Which client each of the account's sites belongs to, one a host. The key on (client, owner) stops a site pointing at another account's client | Service role only; read and changed through `/api/clients` |
| `usage_monthly` (163) | API calls and AI calls an account made in a month (UTC): one row an account, month and kind. `count_usage()` adds one; `account_usage()` reads a month, working out scans and scan time from `scans` and `scan_jobs`. No keys, addresses, prompts or answers | Service role only; read through `/api/account/usage` |
| `phone_use_weeks` (195) | Weekly totals for deciding on a native app: people who used the dashboard, how many on a phone, how many we couldn't tell, and how many have alerts on a phone. No account, name or browser. `count_phone_use()` makes the row from `auth.sessions` | Service role only (RLS on, no policies) |
| `free_check_days` | How many free checks finished each day (migration 155): a date and a number, nothing about the site or who asked. `count_free_check()` adds one; `weekly_funnel()` reads it with the sign-up, first-proof and first-payment totals | Service role only (RLS on, no policies) |

All cascade from `auth.users`, so account erasure removes them. `cleanup-retention.ts` deletes `asset_events` older than 13 months. Criticality and environment edited on the register are mirrored onto every `monitored_targets` row for the host.

## Entity-relationship (core)

```mermaid
erDiagram
    users ||--o| subscriptions : has
    users ||--o{ scans : owns
    users ||--o{ monitored_targets : owns
    users ||--o{ verifications : owns
    users ||--o{ repo_connections : owns
    users ||--o{ api_keys : owns
    users ||--o{ webhooks : owns
    users ||--o{ teams : owns
    users ||--o{ cloud_credentials : owns
    users ||--o| m365_tenants : connects
    users ||--o{ ticket_integrations : owns
    users ||--o{ finding_lifecycle : owns
    users ||--o{ finding_triage : owns
    users ||--o{ exploitability_assessments : owns
    scans ||--o{ exploitability_assessments : assessed
    engagements ||--o{ engagement_scope_hosts : scopes
    engagements o|--o{ engagements : "repeated as"
    engagements ||--o{ exploit_chains : maps
    engagements ||--o{ exploit_simulations : plans
    engagements ||--o{ engagement_contacts : contacts
    engagements ||--o{ engagement_testing_windows : slots
    engagements ||--o| engagement_reports : "reported in"
    engagement_reports ||--o{ engagement_report_items : contains
    engagement_reports ||--o{ engagement_report_versions : "kept as published"
    engagements ||--o{ engagement_coverage : "test areas"
    engagements ||--o{ engagement_checklist : "tests in each area"
    engagements ||--o{ engagement_findings : "confirmed as we go"
    engagements ||--o{ engagement_activity : "test log"
    engagements ||--o{ engagement_finding_work : "who is fixing it"
    engagements ||--o{ engagement_retests : "asked for again"
    engagement_retests ||--o{ engagement_retest_items : covers
    engagement_report_items ||--o{ engagement_retest_items : "tested again"
    engagements ||--o{ engagement_letters : "proved by"
    engagements ||--o{ engagement_secrets : "sealed, erased at the end"
    engagements ||--o{ engagement_tester_access : "opened to"
    engagement_findings ||--o{ engagement_screenshots : "shown by"
    engagements ||--o{ engagement_messages : "talked about in"
    engagements ||--o{ engagement_alerts : "told about once"
    engagement_requests o|--o| engagements : "booked as"
    engagement_requests ||--o{ engagement_quotes : "priced by"
    users ||--o{ asset_inventory : owns
    users ||--o{ deletion_requests : requests
    users ||--o{ finding_assignments : "owns / is assigned"
    users ||--o{ finding_work_status : "owns (091)"
    users ||--o{ finding_comments : "owns / writes (091)"
    users ||--o{ lookout_reports : "receives (customer)"
    lookout_reports ||--o{ lookout_report_items : contains
    users ||--o| workspace_connections : connects
    users ||--o{ offensive_scan_authorizations : "authorises per host (Tier A)"
    scans ||--|| scan_results : produces
    scans ||--o{ scan_jobs : queued_as
    scans ||--o{ report_shares : shared_via
    monitored_targets ||--o| target_auth_credentials : "authed cred"
    monitored_targets ||--o{ scan_jobs : scheduled_as
    teams ||--o{ team_members : contains
    ticket_integrations ||--o{ ticket_links : "finding->issue ledger"
    finding_lifecycle ||--o| sla_policies : "measured against"
    users {
        uuid id PK "= auth.users.id"
        bool is_admin "self-grant blocked by migration 017"
        text terms_version "accepted Terms version (125), server-written"
        timestamptz terms_accepted_at
    }
    subscriptions {
        text plan "basic|pro|agency|tier_a|lookout_essentials|lookout_assured"
        text status "active|past_due|cancelled"
        timestamptz grace_until "failed payment: active until then (126)"
        text source "stripe|admin override (052)|trial (158)"
        date plan_ends_on "admin-given plan or trial: its last day, UK time (149)"
        bool notify_weekly_fix "default true (079)"
        timestamptz weekly_fix_sent_at "plus weekly_fix_host, _check_id, _title"
    }
    repo_connections {
        text github_repo
        text target_host "site it belongs to (077); null = never scanned"
        timestamptz link_reminder_sent_at "080"
    }
    finding_assignments {
        text target_host
        text check_id "unique with owner + target_host"
        uuid assignee FK
    }
    finding_work_status {
        text check_id "unique with owner + target_host"
        text status "in_progress|mitigated|awaiting_validation"
        timestamptz set_at
    }
    finding_comments {
        text check_id "with owner + target_host"
        uuid author FK "null once deleted"
        text body "plain text, 1-2000"
    }
    lookout_reports {
        text status "draft|published|acknowledged"
        date period_start
        date period_end
    }
    lookout_report_items {
        int priority
        bool included
        text fix_owner "customer|it_supplier|hosting_provider|unknown"
    }
    engagement_reports {
        uuid engagement_id "unique"
        text status "draft|published|acknowledged"
    }
    engagement_report_items {
        int priority
        text outcome "confirmed|not_confirmed|not_tested|false_positive"
        text retest_status "not_retested|fixed|partly_fixed|still_present|could_not_retest"
    }
    offensive_scan_authorizations {
        timestamptz expires_at "at most 30 days out (082)"
        timestamptz revoked_at
    }
    scans {
        text status
        int score "severity penalties weighted by CVSS/KEV/EPSS, floors at 0"
    }
    scan_jobs {
        uuid scan_id FK "null => scheduled"
        text scan_profile "safe|full|offensive"
        text_array retest_check_ids "set => recheck one finding (120)"
        text retest_outcome "still_present|fixed|not_checked"
        timestamptz run_after "null => now; a retry waits until then"
        int retry_count "automatic retries, at most 2"
        bool no_auto_retry "set before an offensive run; never requeued by a machine"
        text failure_code "why it finally failed; scanFailure.ts has the words"
        timestamptz failure_emailed_at "the owner was emailed; silences the site until a scan finishes"
    }
    cloud_credentials {
        text provider "aws|azure|gcp"
        jsonb credentials_encrypted "AES-256-GCM, CREDENTIALS_ENC_KEY"
        text systems_status "read|refused|failed, null before the first look"
        timestamptz systems_checked_at
        int systems_found
        text_array systems_unread "services the last look could not read"
    }
    blog_posts {
        text status "draft|published|scheduled"
        text meta_description
        text made_by "template|ai; null when a person wrote it, or from before migration 191"
        text correction "shown at the top of the post"
        timestamptz corrected_at "set exactly when correction is"
    }
```

## RLS / credential-sensitivity tiers

**Two-step sign-in (migration 116).** Every table with a policy for signed-in
people also has a restrictive one, `session_meets_two_factor()`: someone with a
verified second factor gets no rows, and can't write, until the session has used
it. It looks at the person signed in, not the owner of the data. Exempt:
`blog_posts` and `rbac_permissions`, which anyone can read. Since migration 146
the same check needs the sign-in to still exist in `auth.sessions`, so one that
was ended stops at its next request, not when its token expires. Since migration
156 it also refuses a sign-in that began 30 days ago or more, however often it
was used, and `cleanup-retention.ts` deletes it from `auth.sessions` that night.
`src/lib/signInAge.ts` holds the same number for the API and the dashboard, and
a test keeps them equal.

**A team that requires two-step sign-in (migration 146).** From
`teams.two_step_required_from`, `caller_team_ids()` and
`caller_can_view_owner()` leave the team out for a member with no verified
factor. Every team policy goes through one of the two; a new one must as well.
`teamTwoStep.ts` applies the same rule on the server.

```mermaid
flowchart TB
    classDef t1 fill:#2d6a4f,stroke:#1b4332,color:#fff
    classDef t2 fill:#1168bd,stroke:#0b4884,color:#fff
    classDef t3 fill:#5a189a,stroke:#3c096c,color:#fff
    classDef t4 fill:#6a040f,stroke:#370617,color:#fff
    T1[Tier 1 - owner read + owner write via RLS:<br/>scans, monitored_targets, verifications, repo_connections,<br/>api_keys, webhooks, subscriptions webhook URLs]:::t1
    T2[Tier 2 - owner read, SERVICE-ROLE write only:<br/>scan_results, scan_jobs, finding_lifecycle, finding_triage,<br/>asset_inventory, dns_snapshots, emerging_threat_alerts, ce_profiles,<br/>lookalike_domains, software_lists, lookout_contacts, ticket_links, deletion_requests,<br/>m365_tenants - tenant ID only, no secret,<br/>exploitability_assessments, engagements, engagement_scope_hosts,<br/>engagement_contacts, engagement_testing_windows,<br/>exploit_chains - staff ids and approvals hidden (174) -,<br/>finding_comments - team members read too]:::t2
    T3[Tier 3 - validate-before-save, service-role write:<br/>ticket_integrations, oncall, siem_integrations,<br/>cloud_credentials, target_auth_credentials,<br/>uptime_integrations - key encrypted, no client policy,<br/>workspace_connections - refresh token sealed, no client policy]:::t3
    T4[Tier 4 - no client policy at all:<br/>audit_logs, contact_enquiries,<br/>report_shares no public SELECT - token-match route only,<br/>finding_assignments, finding_work_status, other_work,<br/>lookout_reports, lookout_report_items, lookout_report_versions, certificate_reminders, pulse_days, trials, trial_sites, usage_monthly, api_idempotency_keys, notices, siem_waiting, oncall_waiting, chat_waiting, email_waiting,<br/>clients, client_sites,<br/>engagement_report_versions, threat_changes, threat_change_alerts, chat_alert_failures,<br/>engagement_reports, engagement_report_items,<br/>engagement_coverage, engagement_checklist, engagement_findings, engagement_activity,<br/>engagement_retests, engagement_retest_items, engagement_letters,<br/>engagement_secrets - values sealed -,<br/>exploit_simulations,<br/>engagement_finding_work, engagement_finding_returns, engagement_reminders,<br/>engagement_requests, engagement_quotes, engagement_messages,<br/>engagement_alerts, engagement_screenshots, engagement_tester_access, finding_library,<br/>engagement_readiness, engagement_risk_decisions,<br/>testers, tester_qualifications, engagement_testers<br/>read and written only through API routes]:::t4
    N1["Secrets at rest: Tier-3 tokens, keys, session cookies and cloud credentials<br/>are sealed with AES-256-GCM on write (credentialEncryption.ts); legacy plaintext rows<br/>are rewritten by encrypt-stored-secrets.yml. S-1/S-2 are fixed in code; OT-05 confirms the key in Azure"]:::t3
    N3["No CVE tables: 069's cve_cpe_matches, cve_records, cve_index_state dropped in 081.<br/>The index is objects in the Supabase Storage bucket cve-index"]:::t2
    N2["Dead schema: organizations, org_members, rbac, sso_providers<br/>migrations 034-036 - zero code importers. No multi-org/MSP tenancy exists."]:::t4
    T3 -.-> N1
```

> **`monitored_targets.criticality` / `.environment` (067).** `low | normal |
> high` (default `normal`) and `production | staging | development | test` (or
> null). They weight the estate "fix this first" rank (`estatePriority.ts`).
> Owner-writable under 026's UPDATE policy like `scan_profile`; team members
> can read but not change them. Since 095 the dashboard writes them through
> `PUT /api/asset-register/site` (owner or team admin), which records them on
> the host's `assets` row and mirrors them back here, so both always agree.

> **Review findings referenced:** S-1/S-2 (plaintext credentials-at-rest, since
> fixed in code: see "Secrets at rest" in `ARCHITECTURE-NOTES.md`) and the
> dead org/RBAC/SSO schema are detailed in
> [`PRODUCT-REVIEW-2026-10.md`](PRODUCT-REVIEW-2026-10.md) (Phase 6 / Phase 1).
