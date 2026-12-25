-- Migration 135: an index for one finding's history (GET /api/findings/history).
--
-- The history of a finding is read from audit_logs by what each entry says it
-- was about: metadata.items[] = { owner, host, check_id } for triage,
-- assignments and findings that came back, or metadata { owner, host,
-- check_id } for a status change or a comment. Only entries about findings are
-- indexed, so nothing else that writes to the audit log pays for it.
--
-- Idempotent: safe to re-run.

create index if not exists audit_logs_finding_idx on public.audit_logs using gin (metadata jsonb_path_ops) where resource_type = 'finding';
