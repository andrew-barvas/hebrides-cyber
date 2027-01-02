// @vitest-environment node
import { randomUUID } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { DB_TESTS_ENABLED, asActor, attempt, createTestDb, type Actor, type TestDb } from "./harness";

// Fixed ids so assertions read clearly.
const A = "aaaaaaaa-0000-0000-0000-000000000001"; // owner A (active pro subscription)
const B = "bbbbbbbb-0000-0000-0000-000000000002"; // owner B (no subscription)
const M = "cccccccc-0000-0000-0000-000000000003"; // member of A's team
const SCAN_A = "a1000000-0000-0000-0000-000000000001";
const SCAN_B = "b1000000-0000-0000-0000-000000000002";
const ENG_A = "a2000000-0000-0000-0000-000000000001";
const ENG_B = "b2000000-0000-0000-0000-000000000002";
const QN_A = "a3000000-0000-0000-0000-000000000001";
const QN_B = "b3000000-0000-0000-0000-000000000002";
const WH_A = "a4000000-0000-0000-0000-000000000001";
const WH_B = "b4000000-0000-0000-0000-000000000002";
const THREAT_T = "a6000000-0000-0000-0000-000000000001";
const ASSET_A = "a6000000-0000-0000-0000-0000000000a1";
const ASSET_B = "b6000000-0000-0000-0000-0000000000b2";
const EXP_A = "a7000000-0000-0000-0000-000000000001";
const EXP_B = "b7000000-0000-0000-0000-000000000002";

const asA: Actor = { role: "authenticated", uid: A };
const asB: Actor = { role: "authenticated", uid: B };
const asM: Actor = { role: "authenticated", uid: M };
const anon: Actor = { role: "anon" };
const service: Actor = { role: "service_role" };

/**
 * Per-table: how to select "the owner's rows", and a valid insert for an owner.
 * ownerCol is the column that holds the owning user id.
 */
interface TableSpec {
  table: string;
  ownerCol: string;
  /** insert statement taking the owner uuid as $1 (and unique-safe) */
  insert: string;
}

const KEY_TABLES: TableSpec[] = [
  { table: "scans", ownerCol: "owner", insert: "insert into scans (owner, target_url) values ($1, 'https://x.test')" },
  { table: "subscriptions", ownerCol: "owner", insert: "insert into subscriptions (owner, plan) values ($1, 'basic')" },
  { table: "finding_lifecycle", ownerCol: "owner", insert: "insert into finding_lifecycle (owner, target_host, check_id, severity, title, first_seen_at, last_seen_at) values ($1, 'new.test', 'c.new', 'low', 't', now(), now())" },
  { table: "finding_triage", ownerCol: "owner", insert: "insert into finding_triage (owner, target_host, check_id, state, reason) values ($1, 'new.test', 'c.new', 'false_positive', 'a sufficiently long reason')" },
  { table: "ticket_links", ownerCol: "owner", insert: "insert into ticket_links (owner, provider, target_host, check_id, issue_key, issue_url) values ($1, 'jira', 'new.test', 'c.new', 'K-1', 'https://j.test/K-1')" },
  { table: "emerging_threat_alerts", ownerCol: "owner", insert: "insert into emerging_threat_alerts (owner, target_host, cve_id, confidence, product) values ($1, 'new.test', 'CVE-2099-1', 'affected', 'p')" },
  { table: "api_keys", ownerCol: "owner", insert: "insert into api_keys (owner, name, key_hash, key_prefix) values ($1, 'k', 'hash-new', 'hc_new')" },
  { table: "repo_connections", ownerCol: "owner", insert: "insert into repo_connections (owner, github_repo) values ($1, 'org/new')" },
  { table: "monitored_targets", ownerCol: "owner", insert: "insert into monitored_targets (owner, target_url) values ($1, 'https://new.test')" },
  { table: "verifications", ownerCol: "owner", insert: "insert into verifications (owner, domain, token) values ($1, 'new.test', 'tok-new')" },
  { table: "scan_jobs", ownerCol: "owner", insert: "insert into scan_jobs (owner, target_url) values ($1, 'https://new.test')" },
  { table: "deletion_requests", ownerCol: "owner", insert: "insert into deletion_requests (owner) values ($1)" },
  { table: "asset_inventory", ownerCol: "owner", insert: "insert into asset_inventory (owner, target_url, hostname, kind) values ($1, 'https://new.test', 'new.test', 'domain')" },
  { table: "dns_snapshots", ownerCol: "owner", insert: "insert into dns_snapshots (owner, target_host) values ($1, 'new.test')" },
  { table: "offensive_scan_authorizations", ownerCol: "owner", insert: "insert into offensive_scan_authorizations (owner, target_host, authorized_by, scope) values ($1, 'new.test', $1, 'ack')" },
  { table: "lookalike_domain_sweeps", ownerCol: "owner", insert: "insert into lookalike_domain_sweeps (owner, target_domain) values ($1, 'new.test')" },
  { table: "lookalike_domains", ownerCol: "owner", insert: "insert into lookalike_domains (owner, target_domain, candidate_domain, technique) values ($1, 'new.test', 'new-x.test', 'omission')" },
  { table: "software_flaw_statements", ownerCol: "owner", insert: "insert into software_flaw_statements (owner, list_id, ecosystem, part, version, flaw_id, justification, detail, review_on) values ($1, '00000000-0000-4000-8000-000000000186', 'npm', 'b', '1', 'F', 'component_not_present', 'forged by a client', current_date)" },
  { table: "software_lists", ownerCol: "owner", insert: "insert into software_lists (owner, name, format) values ($1, 'new', 'spdx')" },
  { table: "lookout_contacts", ownerCol: "owner", insert: "insert into lookout_contacts (owner, name, email) values ($1, 'New', 'new@x.test')" },
  { table: "cloud_credentials", ownerCol: "owner", insert: "insert into cloud_credentials (owner, provider, label, credentials_encrypted) values ($1, 'aws', 'new', '{}'::jsonb)" },
  { table: "sla_policies", ownerCol: "owner", insert: "insert into sla_policies (owner) values ($1)" },
  { table: "dmarc_reports", ownerCol: "owner", insert: "insert into dmarc_reports (owner, domain, org_name, report_id) values ($1, 'new.test', 'google.com', 'rpt-new')" },
  { table: "dmarc_ingest_tokens", ownerCol: "owner", insert: "insert into dmarc_ingest_tokens (owner, token) values ($1, 'tok-new-0123456789abcdef')" },
  { table: "ce_self_assessment", ownerCol: "owner", insert: "insert into ce_self_assessment (owner, control, question_key, answer) values ($1, 'Malware protection', 'malware.protection', 'yes')" },
  { table: "ce_profiles", ownerCol: "owner", insert: "insert into ce_profiles (owner) values ($1)" },
  { table: "uptime_monitors", ownerCol: "owner", insert: "insert into uptime_monitors (owner, target_url, provider, external_id) values ($1, 'https://new.test', 'uptimerobot', '999')" },
  { table: "custom_nuclei_templates", ownerCol: "owner", insert: "insert into custom_nuclei_templates (owner, template_id, name, severity, yaml) values ($1, 'new-check', 'n', 'low', 'y')" },
  { table: "m365_tenants", ownerCol: "owner", insert: "insert into m365_tenants (owner, tenant_id) values ($1, '99999999-9999-9999-9999-999999999999')" },
  { table: "exploitability_assessments", ownerCol: "owner", insert: `insert into exploitability_assessments (owner, scan_id, host, check_id, score, band, confidence, factors, conditions, model_version, catalogue_version) values ($1, '${SCAN_A}', 'new.test', 'c.new', 50, 'plausible', 'low', '[]', '[]', 'exp-v1', 'pc-test')` },
  { table: "engagements", ownerCol: "owner", insert: "insert into engagements (owner, reference, created_by) values ($1, 'ref-new', $1)" },
  { table: "engagement_scope_hosts", ownerCol: "owner", insert: `insert into engagement_scope_hosts (engagement_id, owner, host, included, added_by) values ('${ENG_A}', $1, 'new.test', true, $1)` },
  { table: "exploit_chains", ownerCol: "owner", insert: `insert into exploit_chains (owner, engagement_id, chain_set, chain_count, model_version, catalogue_version) values ($1, '${ENG_A}', '{}', 0, 'exp-v1', 'pc-test')` },
  { table: "questionnaires", ownerCol: "owner", insert: "insert into questionnaires (owner, name, source_format, question_column) values ($1, 'new.csv', 'csv', 0)" },
  { table: "questionnaire_answers", ownerCol: "owner", insert: `insert into questionnaire_answers (questionnaire_id, owner, row_index, question) values ('${QN_A}', $1, 99, 'Is MFA enforced?')` },
  { table: "kit_items", ownerCol: "owner", insert: "insert into kit_items (owner, catalogue_id, version) values ($1, 'synology-dsm', '7.2.1')" },
  { table: "finding_comments", ownerCol: "owner", insert: "insert into finding_comments (owner, target_host, check_id, author, body) values ($1, 'new.test', 'c.new', $1, 'a note')" },
  { table: "threat_alert_routes", ownerCol: "owner", insert: "insert into threat_alert_routes (owner) values ($1)" },
  { table: "webhook_deliveries", ownerCol: "owner", insert: `insert into webhook_deliveries (owner, webhook_id, event_id, event_type, payload) values ($1, '${WH_A}', 'evt_new0new0new0', 'scan.completed', '{}')` },
  // Migration 097. The team reads these too: threatFixTracker.db.test.ts.
  { table: "threat_risk_acceptances", ownerCol: "owner", insert: `insert into threat_risk_acceptances (owner, exposure_id, reason, requested_until) values ($1, '${EXP_A}', 'Waiting on the vendor', now() + interval '30 days')` },
  { table: "threat_checklist_progress", ownerCol: "owner", insert: `insert into threat_checklist_progress (owner, exposure_id, item_position, item_text) values ($1, '${EXP_A}', 99, 'Rotate the keys')` },
  { table: "threat_rechecks", ownerCol: "owner", insert: `insert into threat_rechecks (owner, exposure_id, asset_id, checks, scan_job_id) values ($1, '${EXP_A}', '${ASSET_A}', '{http.banner}', gen_random_uuid())` },
  { table: "assets", ownerCol: "owner", insert: "insert into assets (owner, kind, asset_key, label) values ($1, 'web_host', 'new.test', 'new.test')" },
  // The children need an asset first; a client can't create one, so the first insert already fails RLS.
  { table: "asset_sources", ownerCol: "owner", insert: "with a as (insert into assets (owner, kind, asset_key, label) values ($1, 'web_host', 'new-src.test', 'new-src.test') returning id) insert into asset_sources (asset_id, owner, source, source_id) select id, $1, 'monitored_target', 'https://new-src.test' from a" },
  { table: "asset_events", ownerCol: "owner", insert: "with a as (insert into assets (owner, kind, asset_key, label) values ($1, 'web_host', 'new-evt.test', 'new-evt.test') returning id) insert into asset_events (asset_id, owner, kind) select id, $1, 'first_seen' from a" },
  // Migration 101. Who else on the team reads them: threatViews.db.test.ts.
  { table: "account_tags", ownerCol: "owner", insert: "insert into account_tags (owner, name) values ($1, 'New tag')" },
  { table: "asset_tags", ownerCol: "owner", insert: "with a as (insert into assets (owner, kind, asset_key, label) values ($1, 'web_host', 'new-tag.test', 'new-tag.test') returning id), t as (insert into account_tags (owner, name) values ($1, 'Newer tag') returning id) insert into asset_tags (asset_id, tag_id, owner) select a.id, t.id, $1 from a, t" },
  { table: "saved_views", ownerCol: "owner", insert: "insert into saved_views (owner, created_by, scope, name, sort) values ($1, $1, 'threat_exposures', 'New view', 'priority')" },
  { table: "threat_exposure_mitigations", ownerCol: "owner", insert: `insert into threat_exposure_mitigations (owner, exposure_id, description) values ($1, '${EXP_A}', 'Blocked at the firewall')` },
  { table: "threat_exposure_notes", ownerCol: "owner", insert: `insert into threat_exposure_notes (owner, exposure_id, author, body) values ($1, '${EXP_A}', $1, 'Checked with the host')` },
  { table: "exposure_rechecks", ownerCol: "owner", insert: "insert into exposure_rechecks (owner, target_url, target_host, reason) values ($1, 'https://new.test', 'new.test', 'kev')" },
  { table: "kev_alerts", ownerCol: "owner", insert: "insert into kev_alerts (owner, cve_id) values ($1, 'CVE-2099-77')" },
  { table: "engagement_contacts", ownerCol: "owner", insert: `insert into engagement_contacts (engagement_id, owner, kind, name, email, added_by) values ('${ENG_A}', $1, 'emergency', 'n', 'n@x.test', $1)` },
  { table: "engagement_testing_windows", ownerCol: "owner", insert: `insert into engagement_testing_windows (engagement_id, owner, starts_at, ends_at, added_by) values ('${ENG_A}', $1, now(), now() + interval '1 hour', $1)` },
];

// Tables a logged-in user may only READ (the server writes with the service
// role). Anything a client forges here would be trusted by server code.
const SERVICE_WRITE_ONLY = [
  "subscriptions", "finding_lifecycle", "finding_triage", "ticket_links",
  "emerging_threat_alerts", "repo_connections", "verifications", "scan_jobs",
  "deletion_requests", "asset_inventory", "dns_snapshots", "offensive_scan_authorizations",
  "lookalike_domain_sweeps", "lookalike_domains", "cloud_credentials", "sla_policies",
  "dmarc_reports", "dmarc_ingest_tokens", "ce_self_assessment", "ce_profiles", "uptime_monitors", "custom_nuclei_templates", "m365_tenants",
  "exploitability_assessments", "engagements", "engagement_scope_hosts", "exploit_chains",
  "questionnaires", "questionnaire_answers", "kit_items", "finding_comments",
  "threat_alert_routes", "webhook_deliveries",
  "threat_risk_acceptances", "threat_checklist_progress", "threat_rechecks", "software_lists", "software_flaw_statements",
  "assets", "asset_sources", "asset_events",
  "account_tags", "asset_tags", "saved_views", "threat_exposure_mitigations", "threat_exposure_notes",
  "exposure_rechecks", "kev_alerts",
  "engagement_contacts", "engagement_testing_windows", "lookout_contacts",
];

// Tables with no client policy at all: even the owner reads nothing.
const SERVICE_ONLY = ["audit_logs", "contact_enquiries", "uptime_integrations", "asset_sync_runs", "asset_list_checks", "version_reads", "agent_retired_tokens", "job_clock", "audit_log_seals", "audit_log_check", "audit_log_explained", "trials", "trial_sites", "usage_monthly", "clients", "client_sites", "exploit_simulations", "api_idempotency_keys"];

// What a client insert attempt looks like for each service-only table, and the parameter it takes.
const SERVICE_ONLY_INSERTS: Record<string, { sql: string; param: string }> = {
  audit_logs: { sql: "insert into audit_logs (actor, action) values ($1, 'x.y')", param: A },
  contact_enquiries: { sql: "insert into contact_enquiries (name, email, message) values ('n', 'e@x.test', $1::text)", param: "m" },
  uptime_integrations: { sql: "insert into uptime_integrations (owner, provider, api_key) values ($1, 'uptimerobot', 'k')", param: A },
  asset_sync_runs: { sql: "insert into asset_sync_runs (owner, source, last_ok_at) values ($1, 'easm', now())", param: A },
  asset_list_checks: { sql: "insert into asset_list_checks (owner, day, list, ok) values ($1, current_date, 'estate_map', true)", param: A },
  job_clock: { sql: "insert into job_clock (workflow, slot) values ('uptime.yml' || $1, now())", param: A },
  agent_retired_tokens: { sql: "insert into agent_retired_tokens (token_hash, device_id) values (repeat('c', 64), $1)", param: A },
  audit_log_seals: { sql: "insert into audit_log_seals (day, entries, digest, seal) values (current_date, 0, repeat('a', 64), repeat($1::text, 64))", param: "b" },
  audit_log_explained: { sql: "insert into audit_log_explained (kind, day, note) values ('day', current_date, $1)", param: "a note long enough" },
  audit_log_check: { sql: "insert into audit_log_check (checked_at, ok) values (now(), $1::boolean)", param: "true" },
  trial_sites: { sql: "insert into trial_sites (site_hash) values (repeat($1::text, 64))", param: "d" },
  clients: { sql: "insert into clients (owner, name) values ($1, 'New client')", param: A },
  client_sites: { sql: "insert into client_sites (owner, host, client_id) values ($1, 'new.test', gen_random_uuid())", param: A },
  api_idempotency_keys: { sql: "insert into api_idempotency_keys (owner, route, key_hash, request_hash) values ($1, '/api/v1/scans', repeat('b', 64), repeat('b', 64))", param: A },
  usage_monthly: { sql: "insert into usage_monthly (owner, month, kind) values ($1, '2026-01-01', 'api_call')", param: A },
  trials: { sql: "insert into trials (owner, site, ends_on) values ($1, 'x.test', current_date)", param: A },
  exploit_simulations: { sql: `insert into exploit_simulations (owner, engagement_id, requested_by, plan, model_version) values ($1, '${ENG_A}', $1, '{}', 'exp-v1')`, param: A },
  version_reads: { sql: "insert into version_reads (scan_id, owner, evidence) values (gen_random_uuid(), $1, '{}')", param: A },
};

describe.skipIf(!DB_TESTS_ENABLED)("row level security (real Postgres)", () => {
  let db: TestDb;

  async function count(actor: Actor, sql: string, params: unknown[] = []): Promise<number> {
    return asActor(db, actor, async (c) => (await c.query(sql, params)).rowCount ?? 0);
  }

  beforeAll(async () => {
    db = await createTestDb();
    const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
    // Migration 059's handle_new_user() trigger creates the matching
    // public.users row automatically on this insert.
    for (const [id, email] of [[A, "a@x.test"], [B, "b@x.test"], [M, "m@x.test"]]) {
      await q("insert into auth.users (id, email) values ($1, $2)", [id, email]);
    }
    await q("insert into scans (id, owner, target_url) values ($1, $2, 'https://a.test')", [SCAN_A, A]);
    await q("insert into scans (id, owner, target_url) values ($1, $2, 'https://b.test')", [SCAN_B, B]);
    await q("insert into version_reads (scan_id, owner, evidence) values ($1, $2, '{}')", [SCAN_A, A]);
    await q("insert into scan_results (scan_id, results) values ($1, '{}'), ($2, '{}')", [SCAN_A, SCAN_B]);
    await q("insert into subscriptions (owner, plan, status) values ($1, 'pro', 'active')", [A]);
    await q("insert into subscriptions (owner, plan, status) values ($1, 'basic', 'active')", [B]);
    for (const [o, h] of [[A, "a.test"], [B, "b.test"]]) {
      await q("insert into finding_lifecycle (owner, target_host, check_id, severity, title, first_seen_at, last_seen_at) values ($1, $2, 'c.1', 'low', 't', now(), now())", [o, h]);
      await q("insert into finding_triage (owner, target_host, check_id, state, reason) values ($1, $2, 'c.1', 'false_positive', 'a sufficiently long reason')", [o, h]);
      await q("insert into finding_comments (owner, target_host, check_id, author, body) values ($1, $2, 'c.1', $1, 'Raised with IT')", [o, h]);
      await q("insert into ticket_links (owner, provider, target_host, check_id, issue_key, issue_url) values ($1, 'jira', $2, 'c.1', 'K-1', 'https://j.test/K-1')", [o, h]);
      await q("insert into emerging_threat_alerts (owner, target_host, cve_id, confidence, product) values ($1, $2, 'CVE-2099-0', 'affected', 'p')", [o, h]);
      await q("insert into api_keys (owner, name, key_hash, key_prefix) values ($1, 'k', $2, $3)", [o, `hash-${h}`, `hc_${h}`]);
      await q("insert into repo_connections (owner, github_repo) values ($1, $2)", [o, `org/${h}`]);
      await q("insert into monitored_targets (owner, target_url) values ($1, $2)", [o, `https://${h}`]);
      await q("insert into verifications (owner, domain, token) values ($1, $2, 'tok')", [o, h]);
      await q("insert into scan_jobs (owner, target_url) values ($1, $2)", [o, `https://${h}`]);
      await q("insert into deletion_requests (owner) values ($1)", [o]);
      await q("insert into asset_inventory (owner, target_url, hostname, kind) values ($1, $2, $3, 'domain')", [o, `https://${h}`, h]);
      await q("insert into dns_snapshots (owner, target_host, ns) values ($1, $2, '{ns1.x.test}')", [o, h]);
      await q("insert into offensive_scan_authorizations (owner, target_host, authorized_by, scope) values ($1, $2, $1, 'ack')", [o, h]);
      await q("insert into lookalike_domain_sweeps (owner, target_domain) values ($1, $2)", [o, h]);
      await q("insert into lookalike_domains (owner, target_domain, candidate_domain, technique) values ($1, $2, $3, 'omission')", [o, h, `x-${h}`]);
      await q("insert into software_lists (owner, name, format) values ($1, $2, 'cyclonedx')", [o, h]);
      // One with a known id, for the software_flaw_statements insert to point at.
      await q("insert into software_lists (id, owner, name, format) values ('00000000-0000-4000-8000-000000000186', $1, 'known', 'spdx') on conflict (id) do nothing", [o]);
      await q("insert into software_flaw_statements (owner, list_id, ecosystem, part, version, flaw_id, justification, detail, review_on) select owner, id, 'npm', 'a', '1', 'F', 'component_not_present', 'Not in what we run', current_date from software_lists where owner = $1", [o]);
      await q("insert into lookout_contacts (owner, name, email) values ($1, 'Ann', $2)", [o, `ann@${h}`]);
      await q("insert into cloud_credentials (owner, provider, label, credentials_encrypted) values ($1, 'aws', $2, '{}'::jsonb)", [o, `cred-${h}`]);
      await q("insert into sla_policies (owner) values ($1)", [o]);
      await q("insert into dmarc_reports (owner, domain, org_name, report_id) values ($1, $2, 'google.com', $3)", [o, h, `rpt-${h}`]);
      await q("insert into dmarc_ingest_tokens (owner, token) values ($1, $2)", [o, `tok-${h}-0123456789abcdef`]);
      await q("insert into ce_self_assessment (owner, control, question_key, answer) values ($1, 'Malware protection', 'malware.protection', 'yes')", [o]);
      await q("insert into ce_profiles (owner) values ($1)", [o]);
      await q("insert into uptime_monitors (owner, target_url, provider, external_id) values ($1, $2, 'uptimerobot', $3)", [o, `https://${h}`, `ext-${h}`]);
      await q("insert into custom_nuclei_templates (owner, template_id, name, severity, yaml) values ($1, $2, 'n', 'low', 'y')", [o, `chk-${h.replace(/[^a-z0-9]/g, "-")}`]);
      await q("insert into uptime_integrations (owner, provider, api_key) values ($1, 'uptimerobot', 'enc:k')", [o]);
      await q("insert into m365_tenants (owner, tenant_id) values ($1, gen_random_uuid())", [o]);
      await q("insert into security_profiles (owner, target_host, slug) values ($1, $2, $3)", [o, h, o.replace(/-/g, "").slice(0, 20)]);
      await q("insert into exploitability_assessments (owner, scan_id, host, check_id, score, band, confidence, factors, conditions, model_version, catalogue_version) values ($1, $2, $3, 'c.1', 50, 'plausible', 'low', '[]', '[]', 'exp-v1', 'pc-test')", [o, o === A ? SCAN_A : SCAN_B, h]);
      const eng = o === A ? ENG_A : ENG_B;
      await q("insert into engagements (id, owner, reference, created_by) values ($1, $2, 'ref-1', $2)", [eng, o]);
      await q("insert into engagement_scope_hosts (engagement_id, owner, host, included, added_by) values ($1, $2, $3, true, $2)", [eng, o, h]);
      await q("insert into exploit_chains (owner, engagement_id, chain_set, chain_count, model_version, catalogue_version) values ($1, $2, '{}', 0, 'exp-v1', 'pc-test')", [o, eng]);
      await q("insert into exploit_simulations (owner, engagement_id, requested_by, plan, model_version) values ($1, $2, $1, '{}', 'exp-v1')", [o, eng]);
      await q("insert into engagement_contacts (engagement_id, owner, kind, name, email, added_by) values ($1, $2, 'emergency', 'n', 'n@x.test', $2)", [eng, o]);
      await q("insert into engagement_testing_windows (engagement_id, owner, starts_at, ends_at, added_by) values ($1, $2, now(), now() + interval '1 hour', $2)", [eng, o]);
      const qn = o === A ? QN_A : QN_B;
      await q("insert into questionnaires (id, owner, name, source_format, question_column) values ($1, $2, 'supplier.xlsx', 'xlsx', 1)", [qn, o]);
      await q("insert into questionnaire_answers (questionnaire_id, owner, row_index, question, status) values ($1, $2, 0, 'Do you enforce MFA?', 'accepted')", [qn, o]);
      const kit = await q("insert into kit_items (owner, catalogue_id, model, version) values ($1, 'draytek-vigor', '2865', '4.4.5') returning id", [o]);
      await q("insert into emerging_threat_alerts (owner, target_host, cve_id, confidence, product, kit_item_id) values ($1, $2, 'CVE-2099-8', 'affected', 'DrayTek Vigor', $3)", [o, `kit:${kit.rows[0].id}`, kit.rows[0].id]);
      await q("insert into threat_alert_routes (owner) values ($1)", [o]);
      const wh = o === A ? WH_A : WH_B;
      await q("insert into webhooks (id, owner, url, secret) values ($1, $2, 'https://hooks.test/x', 'enc:s')", [wh, o]);
      await q("insert into webhook_deliveries (owner, webhook_id, event_id, event_type, payload) values ($1, $2, 'evt_0123456789ab', 'scan.completed', '{}')", [o, wh]);
      // The asset register (095): a web host and a device per owner, each with a source and an event.
      for (const [kind, key, source] of [["web_host", h, "monitored_target"], ["device", `device:${o}`, "agent_device"]]) {
        const asset = await q("insert into assets (owner, kind, asset_key, label) values ($1, $2, $3, $3) returning id", [o, kind, key]);
        await q("insert into asset_sources (asset_id, owner, source, source_id) values ($1, $2, $3, $4)", [asset.rows[0].id, o, source, key]);
        await q("insert into asset_events (asset_id, owner, kind) values ($1, $2, 'first_seen')", [asset.rows[0].id, o]);
        const tag = await q("insert into account_tags (owner, name) values ($1, $2) returning id", [o, kind]);
        await q("insert into asset_tags (asset_id, tag_id, owner) values ($1, $2, $3)", [asset.rows[0].id, tag.rows[0].id, o]);
      }
      await q("insert into asset_sync_runs (owner, source, last_ok_at) values ($1, 'monitored_target', now())", [o]);
      await q("insert into asset_list_checks (owner, day, list, ok) values ($1, current_date, 'threat_watch', true)", [o]);
      await q("insert into job_clock (workflow, slot) values ($1, now())", [`job-${o}.yml`]);
      const agent = await q("insert into agent_devices (owner, name, token_hash, token_prefix) values ($1, 'PC', encode(sha256($2::bytea), 'hex'), 'hcd_x') returning id", [o, `now-${o}`]);
      await q("insert into agent_retired_tokens (token_hash, device_id) values (encode(sha256($1::bytea), 'hex'), $2)", [`old-${o}`, agent.rows[0].id]);
      const job = await q("insert into scan_jobs (owner, target_url, scan_profile) values ($1, $2, 'exposure') returning id", [o, `https://${h}`]);
      const recheck = await q("insert into exposure_rechecks (owner, target_url, target_host, reason, scan_job_id) values ($1, $2, $3, 'kev', $4) returning id", [o, `https://${h}`, h, job.rows[0].id]);
      await q("insert into emerging_threat_alerts (owner, target_host, cve_id, confidence, product, recheck_id, recheck_status, match_tech, match_ranges) values ($1, $2, 'CVE-2099-9', 'affected', 'OpenSSH', $3, 'queued', 'svc:22/tcp', '[{\"source\":\"nvd\",\"endExcluding\":\"9.8\"}]')", [o, h, recheck.rows[0].id]);
      await q("insert into kev_alerts (owner, cve_id, hosts) values ($1, 'CVE-2099-9', $2)", [o, [h]]);
    }
    await q("insert into threats (id, slug, name) values ($1, 'rls-threat', 'RLS threat')", [THREAT_T]);
    for (const [o, asset, exposure] of [[A, ASSET_A, EXP_A], [B, ASSET_B, EXP_B]]) {
      await q("insert into threat_assets (id, owner, kind, asset_key, label) values ($1, $2, 'web_host', 'www.x.test', 'www.x.test')", [asset, o]);
      await q("insert into threat_exposures (id, owner, threat_id, asset_id, verdict, confidence, reason, evidence_hash, catalogue_version, status) values ($1, $2, $3, $4, 'exposed', 'high', 'version_in_range', 'h', 1, 'open')", [exposure, o, THREAT_T, asset]);
      // Decided and settled, so the one-open-per-exposure rules leave room for KEY_TABLES' inserts.
      await q("insert into threat_risk_acceptances (owner, exposure_id, reason, requested_until, decision, decided_at) values ($1, $2, 'Waiting on the vendor', now(), 'rejected', now())", [o, exposure]);
      await q("insert into threat_checklist_progress (owner, exposure_id, item_position, item_text) values ($1, $2, 0, 'Rotate the keys')", [o, exposure]);
      await q("insert into threat_exposure_mitigations (owner, exposure_id, description) values ($1, $2, 'Blocked at the firewall')", [o, exposure]);
      await q("insert into threat_exposure_notes (owner, exposure_id, author, body) values ($1, $2, $1, 'Checked with the host')", [o, exposure]);
      await q("insert into saved_views (owner, created_by, scope, name, sort) values ($1, $1, 'threat_exposures', 'Mine', 'priority')", [o]);
      await q("insert into threat_rechecks (owner, exposure_id, asset_id, checks, scan_job_id, status, outcome, settled_at) values ($1, $2, $3, '{http.banner}', gen_random_uuid(), 'settled', 'fixed', now())", [o, exposure, asset]);
    }
    await q("insert into audit_logs (actor, action) values ($1, 'scan.started')", [A]);
    // B's, so that A's refused insert below is refused by the rules and not as a second trial.
    await q("insert into trials (owner, site, ends_on) values ($1, 'b.test', current_date)", [B]);
    await q("insert into usage_monthly (owner, month, kind, uses) values ($1, '2026-01-01', 'api_call', 1)", [B]);
    await q("insert into trial_sites (site_hash) values (repeat('c', 64))");
    await q("insert into notices (person, owner, kind, title) values ($1, $1, 'site-down', 'T')", [A]);
    await q("insert into api_idempotency_keys (owner, route, key_hash, request_hash) values ($1, '/api/v1/scans', repeat('a', 64), repeat('a', 64))", [A]);
    await q("with c as (insert into clients (owner, name) values ($1, 'Bakery') returning id) insert into client_sites (owner, host, client_id) select $1, 'b.test', id from c", [B]);
    await q("insert into audit_log_seals (day, entries, digest, seal) values ('2026-01-01', 0, repeat('a', 64), repeat('b', 64))");
    await q("insert into audit_log_check (checked_at, ok) values (now(), true)");
    await q("insert into audit_log_explained (kind, day, note) values ('day', '2026-01-01', 'Seeded for this test')");
    await q("insert into contact_enquiries (name, email, message) values ('n', 'e@x.test', 'm')");
    await q("insert into tool_kill_switches (tool_name, disabled) values ('nuclei', true)");
    await q("insert into email_events (recipient_domain, subject, status) values ('acme.test', 's', 'sent')");
    // M is a member of A's team (read-only access to A's scans/targets).
    await q("insert into teams (id, name, owner_id) values ('dddddddd-0000-0000-0000-000000000004', 'A team', $1)", [A]);
    await q("insert into team_members (team_id, user_id) values ('dddddddd-0000-0000-0000-000000000004', $1)", [M]);
  });

  afterAll(async () => {
    await db?.drop();
  });

  describe.each(KEY_TABLES)("$table", ({ table, ownerCol, insert }) => {
    it("lets an owner read exactly their own rows", async () => {
      const mine = await asActor(db, asA, async (c) => (await c.query(`select ${ownerCol} from ${table}`)).rows);
      expect(mine.length).toBeGreaterThan(0);
      expect(mine.every((r) => r[ownerCol] === A)).toBe(true);
    });

    it("hides another owner's rows", async () => {
      expect(await count(asA, `select 1 from ${table} where ${ownerCol} = $1`, [B])).toBe(0);
      expect(await count(asB, `select 1 from ${table} where ${ownerCol} = $1`, [A])).toBe(0);
    });

    it("shows anon nothing", async () => {
      expect(await count(anon, `select 1 from ${table}`)).toBe(0);
    });

    it("lets the service role read everything", async () => {
      expect(await count(service, `select 1 from ${table}`)).toBeGreaterThanOrEqual(2);
    });

    it("rejects anon writes with an RLS violation", async () => {
      const r = await asActor(db, anon, (c) => attempt(c, insert, [A]));
      expect(r.ok).toBe(false);
      expect(r.code).toBe("42501");
    });

    it("rejects inserting a row owned by someone else with an RLS violation", async () => {
      const r = await asActor(db, asB, (c) => attempt(c, insert, [A]));
      expect(r.ok).toBe(false);
      expect(r.code).toBe("42501");
    });

    it("lets the service role insert", async () => {
      // fresh owner: several tables are unique per owner
      const owner = randomUUID();
      await db.pool.query("insert into auth.users (id, email) values ($1, $2)", [owner, `${owner}@x.test`]);
      const r = await asActor(db, service, (c) => attempt(c, insert, [owner]));
      expect(r.ok, `service_role insert failed: ${r.code}`).toBe(true);
    });
  });

  describe.each(SERVICE_WRITE_ONLY)("%s is service-role-write-only", (table) => {
    const spec = KEY_TABLES.find((t) => t.table === table)!;

    it("rejects an owner inserting their own row", async () => {
      const r = await asActor(db, asA, (c) => attempt(c, spec.insert, [A]));
      expect(r.ok).toBe(false);
      expect(r.code).toBe("42501");
    });

    it("silently affects zero rows on owner UPDATE and DELETE", async () => {
      await asActor(db, asA, async (c) => {
        const upd = await attempt(c, `update ${table} set ${spec.ownerCol} = ${spec.ownerCol}`);
        expect(upd.ok ? upd.rowCount : 0).toBe(0);
        const del = await attempt(c, `delete from ${table}`);
        expect(del.ok ? del.rowCount : 0).toBe(0);
      });
      const { rows } = await db.pool.query(`select count(*)::int n from ${table} where ${spec.ownerCol} = $1`, [A]);
      expect(rows[0].n).toBeGreaterThan(0);
    });
  });

  describe.each(SERVICE_ONLY)("%s has no client access", (table) => {
    it("returns nothing to owners or anon, and rejects client inserts", async () => {
      expect(await count(asA, `select 1 from ${table}`)).toBe(0);
      expect(await count(anon, `select 1 from ${table}`)).toBe(0);
      const { sql: ins, param } = SERVICE_ONLY_INSERTS[table];
      const r = await asActor(db, asA, (c) => attempt(c, ins, [param]));
      expect(r.ok).toBe(false);
      const anonR = await asActor(db, anon, (c) => attempt(c, ins, [param]));
      expect(anonR.ok).toBe(false);
      expect(await count(service, `select 1 from ${table}`)).toBeGreaterThan(0);
    });
  });

  describe("notices", () => {
    it("refuses the person it is for, and visitors, outright: only the server reads or writes them", async () => {
      for (const actor of [asA, anon]) {
        for (const sql of ["select 1 from notices", "insert into notices (person, owner, kind, title) values ($1, $1, 'site-down', 'T')", "update notices set read_at = now()", "delete from notices"]) {
          const r = await asActor(db, actor, (c) => attempt(c, sql, sql.includes("$1") ? [A] : []));
          expect(r.ok, sql).toBe(false);
        }
      }
      expect(await count(service, "select 1 from notices")).toBe(1);
    });
  });

  describe("tool_kill_switches", () => {
    it("is service-role-only: owners and anon can neither read nor write it", async () => {
      expect(await count(asA, "select 1 from tool_kill_switches")).toBe(0);
      expect(await count(anon, "select 1 from tool_kill_switches")).toBe(0);
      const ins = "insert into tool_kill_switches (tool_name, disabled) values ('zap', true)";
      expect((await asActor(db, asA, (c) => attempt(c, ins))).ok).toBe(false);
      expect((await asActor(db, anon, (c) => attempt(c, ins))).ok).toBe(false);
      expect(await count(service, "select 1 from tool_kill_switches")).toBeGreaterThan(0);
    });
  });

  describe("team_invites", () => {
    it("is service-role-only: invites are managed and accepted through the API", async () => {
      await asActor(db, service, async (c) => {
        const team = await c.query("select id from teams limit 1");
        if (team.rows[0]) await c.query("insert into team_invites (team_id, email, token_hash) values ($1, 'sam@example.com', repeat('a', 64)) on conflict do nothing", [team.rows[0].id]);
      });
      expect(await count(asA, "select 1 from team_invites")).toBe(0);
      expect(await count(anon, "select 1 from team_invites")).toBe(0);
      const ins = "insert into team_invites (team_id, email, token_hash) values (gen_random_uuid(), 'x@example.com', repeat('b', 64))";
      expect((await asActor(db, asA, (c) => attempt(c, ins))).ok).toBe(false);
      expect((await asActor(db, anon, (c) => attempt(c, ins))).ok).toBe(false);
    });
  });

  describe("lookout_reports and lookout_report_items", () => {
    it("are service-role-only: admins write and customers read through the API", async () => {
      // Written for good (asActor rolls back), so there is something not to see.
      const report = await db.pool.query("insert into lookout_reports (customer, period_start, period_end) values ($1, current_date - 30, current_date) returning id", [A]);
      try {
        await db.pool.query("insert into lookout_report_items (report_id, host, check_id, severity, title, priority) values ($1, 'a.example', 'headers.hsts', 'medium', 'Missing HSTS', 1)", [report.rows[0].id]);
        await db.pool.query("insert into lookout_report_versions (report_id, customer, version, content, sha256, published_at) values ($1, $2, 1, '{}', repeat('a', 64), now())", [report.rows[0].id, A]);
        await db.pool.query("insert into certificate_reminders (owner, host, valid_to, stage) values ($1, 'a.example', now(), 7)", [A]);
        await db.pool.query("insert into threat_searches (owner, query) values ($1, '?q=exchange')", [A]);
        await db.pool.query("insert into threat_follows (email, query) values ('visitor@example.test', '?q=exchange')");
        await db.pool.query("insert into pulse_days (owner, day, findings_open) values ($1, current_date, 3)", [A]);
        await expectServiceRoleOnly(["pulse_days", "lookout_reports", "lookout_report_items", "lookout_report_versions", "certificate_reminders", "threat_searches", "threat_follows"]);
      } finally {
        await db.pool.query("delete from lookout_reports where id = $1", [report.rows[0].id]);
        await db.pool.query("delete from certificate_reminders where owner = $1", [A]);
        await db.pool.query("delete from threat_searches where owner = $1", [A]);
        await db.pool.query("delete from threat_follows where email = 'visitor@example.test'");
        await db.pool.query("delete from pulse_days where owner = $1", [A]);
      }
      const ins = "insert into lookout_reports (customer, period_start, period_end) values (gen_random_uuid(), current_date, current_date)";
      expect((await asActor(db, asA, (c) => attempt(c, ins))).ok).toBe(false);
    });
  });

  // Seeded as the superuser: asActor rolls back when it finishes, so rows added
  // through it would be gone before anyone tried to read them.
  async function seededEngagement(reference: string, fill: (id: string) => Promise<void>, check: (id: string) => Promise<void>) {
    const { rows } = await db.pool.query("insert into engagements (owner, reference, created_by) values ($1, $2, $1) returning id", [A, reference]);
    try {
      await fill(rows[0].id);
      await check(rows[0].id);
    } finally {
      await db.pool.query("delete from engagements where id = $1", [rows[0].id]);
    }
  }
  /** The row is there, and only the service role can see it. */
  async function expectServiceRoleOnly(tables: string[]) {
    for (const table of tables) {
      expect(await count(service, `select 1 from ${table}`), table).toBeGreaterThan(0);
      expect(await count(asA, `select 1 from ${table}`), table).toBe(0);
      expect(await count(anon, `select 1 from ${table}`), table).toBe(0);
    }
  }

  describe("engagement_reports and engagement_report_items", () => {
    it("are service-role-only: admins write and owners read through the API", async () => {
      await seededEngagement(
        "ref-report",
        async (eng) => {
          const report = await db.pool.query("insert into engagement_reports (engagement_id, owner) values ($1, $2) returning id", [eng, A]);
          await db.pool.query("insert into engagement_report_items (report_id, host, check_id, severity, title, priority) values ($1, 'a.example', 'headers.hsts', 'medium', 'Missing HSTS', 1)", [report.rows[0].id]);
          await db.pool.query("insert into engagement_report_versions (report_id, engagement_id, owner, version, content, sha256, published_at) values ($1, $2, $3, 1, '{}', repeat('a', 64), now())", [report.rows[0].id, eng, A]);
        },
        () => expectServiceRoleOnly(["engagement_reports", "engagement_report_items", "engagement_report_versions"]),
      );
      const ins = "insert into engagement_reports (engagement_id, owner) values (gen_random_uuid(), gen_random_uuid())";
      expect(await asActor(db, asA, (c) => attempt(c, ins))).toMatchObject({ ok: false, code: "42501" });
    });
  });

  describe("engagement_coverage, engagement_checklist, engagement_findings and engagement_activity", () => {
    it("are service-role-only, so a draft finding or an unshared log entry can't be read around the API", async () => {
      await seededEngagement(
        "ref-progress",
        async (eng) => {
          await db.pool.query("insert into engagement_coverage (engagement_id, area, status) values ($1, 'ATHN', 'done')", [eng]);
          await db.pool.query("insert into engagement_checklist (engagement_id, test_id, status) values ($1, 'WSTG-ATHN-01', 'passed')", [eng]);
          await db.pool.query("insert into engagement_findings (engagement_id, owner, source, host, check_id, severity, title) values ($1, $2, 'manual', 'a.example', 'manual:1', 'high', 'Draft')", [eng, A]);
          await db.pool.query("insert into engagement_activity (engagement_id, owner, host, kind, description, started_at) values ($1, $2, 'a.example', 'manual', 'D', now())", [eng, A]);
        },
        () => expectServiceRoleOnly(["engagement_coverage", "engagement_checklist", "engagement_findings", "engagement_activity"]),
      );
      const ins = "insert into engagement_coverage (engagement_id, area) values (gen_random_uuid(), 'ATHN')";
      expect(await asActor(db, asA, (c) => attempt(c, ins))).toMatchObject({ ok: false, code: "42501" });
    });
  });

  describe("engagement_retests, engagement_retest_items and engagement_letters", () => {
    const RETEST = "insert into engagement_retests (engagement_id, owner, authorised_by_name, authorised_by_role, authorised_text, authorised_until) values ($1, $2, 'N', 'R', 'T', now() + interval '30 days') returning id";

    it("are service-role-only, allow one open retest at a time, and hold their findings in place", async () => {
      await seededEngagement(
        "ref-retest",
        async (eng) => {
          const report = (await db.pool.query("insert into engagement_reports (engagement_id, owner) values ($1, $2) returning id", [eng, A])).rows[0].id;
          const item = (await db.pool.query("insert into engagement_report_items (report_id, host, check_id, severity, title, priority) values ($1, 'a.example', 'x', 'low', 'T', 1) returning id", [report])).rows[0].id;
          const retest = (await db.pool.query(RETEST, [eng, A])).rows[0].id;
          await db.pool.query("insert into engagement_retest_items (retest_id, item_id) values ($1, $2)", [retest, item]);
          await db.pool.query("insert into engagement_letters (engagement_id, owner, code, details) values ($1, $2, 'ABCDE-FGHJK-MNPQR-STVWX', '{}')", [eng, A]);
        },
        async (eng) => {
          await expectServiceRoleOnly(["engagement_retests", "engagement_retest_items", "engagement_letters"]);
          expect(await asActor(db, service, (c) => attempt(c, RETEST, [eng, A]))).toMatchObject({ ok: false, code: "23505" });
          const replaceItems = "delete from engagement_report_items where report_id = (select id from engagement_reports where engagement_id = $1)";
          expect(await asActor(db, service, (c) => attempt(c, replaceItems, [eng]))).toMatchObject({ ok: false, code: "23503" });
        },
      );
      // seededEngagement deleted the engagement, retests and all: erasure still works.
      expect(await count(service, "select 1 from engagement_retests")).toBe(0);
    });
  });

  describe("finding_library and imported findings (159)", () => {
    const LIB = "insert into finding_library (title, severity) values ($1, 'low')";
    it("the library is service-role-only and holds a title once, whatever its capitals", async () => {
      await db.pool.query(LIB, ["Weak lock-out"]);
      try {
        await expectServiceRoleOnly(["finding_library"]);
        expect(await asActor(db, service, (c) => attempt(c, LIB, ["WEAK lock-out"]))).toMatchObject({ ok: false, code: "23505" });
        expect(await asActor(db, { role: "authenticated", uid: A }, (c) => attempt(c, LIB, ["Mine"]))).toMatchObject({ ok: false });
      } finally {
        await db.pool.query("delete from finding_library");
      }
    });

    it("an imported finding is taken once for each system, and an unknown source isn't", async () => {
      const ADD = "insert into engagement_findings (engagement_id, owner, source, host, check_id, severity, title) values ($1, $2, $3, 'a.example', 'import:nessus:1', 'low', 'T')";
      await seededEngagement(
        "ref-import",
        async (eng) => {
          await db.pool.query(ADD, [eng, A, "import"]);
        },
        async (eng) => {
          expect(await asActor(db, service, (c) => attempt(c, ADD, [eng, A, "import"]))).toMatchObject({ ok: false, code: "23505" });
          expect(await asActor(db, service, (c) => attempt(c, ADD.replace("nessus:1", "nessus:2"), [eng, A, "guess"]))).toMatchObject({ ok: false, code: "23514" });
        },
      );
    });
  });

  describe("other_work", () => {
    it("is service-role-only and holds one row an item", async () => {
      const WORK = "insert into other_work (owner, kind, subject, status) values ($1, $2, $3, $4)";
      await db.pool.query(WORK, [A, "lookalike", "exmple.test", "open"]);
      try {
        await expectServiceRoleOnly(["other_work"]);
        expect(await asActor(db, service, (c) => attempt(c, WORK, [A, "lookalike", "exmple.test", "open"]))).toMatchObject({ ok: false, code: "23505" });
        expect(await asActor(db, service, (c) => attempt(c, WORK, [A, "scan", "x", "open"]))).toMatchObject({ ok: false, code: "23514" });
        expect(await asActor(db, service, (c) => attempt(c, WORK, [A, "software", "x", "confirmed_fixed"]))).toMatchObject({ ok: false, code: "23514" });
        expect(await asActor(db, asA, (c) => attempt(c, WORK, [A, "software", "x", "open"]))).toMatchObject({ ok: false, code: "42501" });
      } finally {
        await db.pool.query("delete from other_work where owner = $1", [A]);
      }
    });
  });

  describe("engagement_finding_work", () => {
    it("is service-role-only, holds one row a finding, and can't say a fix is confirmed", async () => {
      const WORK = "insert into engagement_finding_work (engagement_id, owner, host, check_id, assignee, status) values ($1, $2, 'a.example', $3, $2, $4)";
      const RETURNED = "insert into engagement_finding_returns (engagement_id, owner, host, check_id, seen_at) values ($1, $2, 'a.example', 'tls.expired', '2027-01-05')";
      const REMINDED = "insert into engagement_reminders (engagement_id, owner, about) values ($1, $2, $3)";
      await seededEngagement(
        "ref-work",
        async (eng) => {
          await db.pool.query(WORK, [eng, A, "manual:1", "fixed"]);
          await db.pool.query(RETURNED, [eng, A]);
          await db.pool.query(REMINDED, [eng, A, "fix:2027-01-19"]);
        },
        async (eng) => {
          await expectServiceRoleOnly(["engagement_finding_work", "engagement_finding_returns", "engagement_reminders"]);
          // Reminded of each date once, and of nothing but a date.
          expect(await asActor(db, service, (c) => attempt(c, REMINDED, [eng, A, "fix:2027-01-19"]))).toMatchObject({ ok: false, code: "23505" });
          expect(await asActor(db, service, (c) => attempt(c, REMINDED, [eng, A, "a.example"]))).toMatchObject({ ok: false, code: "23514" });
          // Told once each time it comes back.
          expect(await asActor(db, service, (c) => attempt(c, RETURNED, [eng, A]))).toMatchObject({ ok: false, code: "23505" });
          expect(await asActor(db, service, (c) => attempt(c, WORK, [eng, A, "manual:1", "open"]))).toMatchObject({ ok: false, code: "23505" });
          expect(await asActor(db, service, (c) => attempt(c, WORK, [eng, A, "manual:2", "confirmed_fixed"]))).toMatchObject({ ok: false, code: "23514" });
          expect(await asActor(db, asA, (c) => attempt(c, WORK, [eng, A, "manual:3", "open"]))).toMatchObject({ ok: false, code: "42501" });
        },
      );
      // seededEngagement deleted the engagement: this went with it.
      expect(await count(service, "select 1 from engagement_finding_work")).toBe(0);
    });
  });

  describe("cve_likelihood", () => {
    it("is service-role-only and holds at most 60 points a flaw", async () => {
      await db.pool.query("insert into cve_likelihood (cve_id, points) values ('CVE-2099-30000', '[[\"2026-12-25\", 0.1]]')");
      await expectServiceRoleOnly(["cve_likelihood"]);
      await db.pool.query("delete from cve_likelihood where cve_id = 'CVE-2099-30000'");
      const ADD = "insert into cve_likelihood (cve_id, points) values ($1, (select jsonb_agg(jsonb_build_array('2026-12-25', 0.1)) from generate_series(1, $2::int)))";
      expect(await asActor(db, service, (c) => attempt(c, ADD, ["CVE-2099-30001", 61]))).toMatchObject({ ok: false, code: "23514" });
      expect(await asActor(db, service, (c) => attempt(c, ADD, ["not-a-cve", 1]))).toMatchObject({ ok: false, code: "23514" });
      expect(await asActor(db, asA, (c) => attempt(c, ADD, ["CVE-2099-30002", 1]))).toMatchObject({ ok: false, code: "42501" });
    });
  });

  describe("engagement_fix_dates", () => {
    it("is service-role-only, and goes with its engagement", async () => {
      const DATE = "insert into engagement_fix_dates (engagement_id, owner, host, check_id, due_on, from_team) values ($1, $2, 'a.example', 'manual:1', '2027-01-31', false)";
      await seededEngagement(
        "ref-fix-date",
        async (eng) => {
          await db.pool.query(DATE, [eng, A]);
        },
        async (eng) => {
          await expectServiceRoleOnly(["engagement_fix_dates"]);
          expect(await asActor(db, asA, (c) => attempt(c, DATE, [eng, A]))).toMatchObject({ ok: false, code: "42501" });
        },
      );
      expect(await count(service, "select 1 from engagement_fix_dates")).toBe(0);
    });
  });

  describe("delivery (171)", () => {
    it("is service-role-only, holds one open decision for a finding, and goes with its engagement", async () => {
      const RISK = "insert into engagement_risk_decisions (engagement_id, owner, host, check_id, reason, accepted_by_name, accepted_by_role, review_on) values ($1, $2, 'a.example', 'manual:1', 'Going soon', 'Ann', 'Owner', current_date + $3::int)";
      const READY = "insert into engagement_readiness (engagement_id, item, owner, status) values ($1, 'backups', $2, $3)";
      const tester = (await db.pool.query("insert into testers (name, role) values ('T', 'Tester') returning id")).rows[0].id;
      const ON = "insert into engagement_testers (engagement_id, owner, tester_id) values ($1, $2, $3)";
      try {
        await db.pool.query("insert into tester_qualifications (tester_id, title, awarded_by) values ($1, 'Q', 'Board')", [tester]);
        await seededEngagement(
          "ref-delivery",
          async (eng) => {
            await db.pool.query(RISK, [eng, A, 30]);
            await db.pool.query(READY, [eng, A, "ready"]);
            await db.pool.query(ON, [eng, A, tester]);
          },
          async (eng) => {
            await expectServiceRoleOnly(["engagement_risk_decisions", "engagement_readiness", "testers", "tester_qualifications", "engagement_testers"]);
            expect(await asActor(db, asA, (c) => attempt(c, RISK, [eng, A, 30]))).toMatchObject({ ok: false, code: "42501" });
            expect(await asActor(db, service, (c) => attempt(c, RISK, [eng, A, 30]))).toMatchObject({ ok: false, code: "23505" });
            expect(await asActor(db, service, (c) => attempt(c, RISK, [eng, A, 500]))).toMatchObject({ ok: false, code: "23514" });
            expect(await asActor(db, service, (c) => attempt(c, READY, [eng, A, "maybe"]))).toMatchObject({ ok: false });
            expect(await asActor(db, service, (c) => attempt(c, ON, [eng, A, tester]))).toMatchObject({ ok: false, code: "23505" });
            expect(await asActor(db, service, (c) => attempt(c, "update engagement_risk_decisions set reason = ''"))).toMatchObject({ ok: true });
          },
        );
        for (const t of ["engagement_risk_decisions", "engagement_readiness", "engagement_testers"]) expect(await count(service, `select 1 from ${t}`)).toBe(0);
      } finally {
        await db.pool.query("delete from testers where id = $1", [tester]);
      }
    });
  });

  describe("engagement_leftovers (217)", () => {
    it("is service-role-only, needs a way to remove what the customer is asked to, and goes with its engagement", async () => {
      const ADD = "insert into engagement_leftovers (engagement_id, owner, host, kind, what) values ($1, $2, 'a.example', $3, 'test-1')";
      await seededEngagement(
        "ref-left",
        async (eng) => {
          await db.pool.query(ADD, [eng, A, "account"]);
        },
        async (eng) => {
          await expectServiceRoleOnly(["engagement_leftovers"]);
          expect(await asActor(db, asA, (c) => attempt(c, ADD, [eng, A, "file"]))).toMatchObject({ ok: false, code: "42501" });
          expect(await asActor(db, service, (c) => attempt(c, ADD, [eng, A, "virus"]))).toMatchObject({ ok: false, code: "23514" });
          expect(await asActor(db, service, (c) => attempt(c, "update engagement_leftovers set status = 'asked'"))).toMatchObject({ ok: false, code: "23514" });
          expect(await asActor(db, service, (c) => attempt(c, "update engagement_leftovers set status = 'asked', how_to_remove = 'Delete it'"))).toMatchObject({ ok: true });
        },
      );
      expect(await count(service, "select 1 from engagement_leftovers")).toBe(0);
    });
  });

  describe("engagement_screenshots (164)", () => {
    it("are service-role-only, and the database refuses an unsealed key or a half-done deletion", async () => {
      const FINDING = "insert into engagement_findings (engagement_id, owner, source, host, check_id, severity, title) values ($1, $2, 'manual', 'a.example', 'manual:shot', 'low', 'T') returning id";
      const ADD = "insert into engagement_screenshots (engagement_id, finding_id, owner, caption, object_key, key_sealed, sha256, size_bytes, width, height) values ($1, $2, $3, 'C', $4, $5, repeat('a', 64), 10, 800, 600)";
      let finding = "";
      await seededEngagement(
        "ref-shot",
        async (eng) => {
          finding = (await db.pool.query(FINDING, [eng, A])).rows[0].id;
          await db.pool.query(ADD, [eng, finding, A, "k1", "enc:v1:a:b:c"]);
        },
        async (eng) => {
          await expectServiceRoleOnly(["engagement_screenshots"]);
          expect(await asActor(db, service, (c) => attempt(c, ADD, [eng, finding, A, "k2", "plain-key"]))).toMatchObject({ ok: false, code: "23514" });
          expect(await asActor(db, service, (c) => attempt(c, ADD, [eng, finding, A, "k1", "enc:v1:a:b:c"]))).toMatchObject({ ok: false, code: "23505" });
          for (const half of ["deleted_at = now()", "deleted_at = now(), key_sealed = null", "key_sealed = null"]) expect(await asActor(db, service, (c) => attempt(c, `update engagement_screenshots set ${half}`))).toMatchObject({ ok: false, code: "23514" });
          expect(await asActor(db, service, (c) => attempt(c, "update engagement_screenshots set deleted_at = now(), key_sealed = null, caption = ''"))).toMatchObject({ ok: true });
        },
      );
    });
  });

  describe("finding_files (192)", () => {
    it("are service-role-only, and the database refuses an unsealed key, an unlisted kind and one that is too big", async () => {
      const add = (over: Record<string, unknown> = {}) => {
        const row = { owner: A, target_host: "a.test", check_id: "c.1", name: "a.txt", content_type: "application/pdf", size_bytes: 10, sha256: "a".repeat(64), object_key: "ff1", key_sealed: "enc:v1:a:b:c", ...over };
        const keys = Object.keys(row);
        return [`insert into finding_files (${keys.join(", ")}) values (${keys.map((_, n) => `$${n + 1}`).join(", ")})`, Object.values(row)] as const;
      };
      await db.pool.query(...(add() as [string, unknown[]]));
      try {
        await expectServiceRoleOnly(["finding_files"]);
        for (const bad of [{ key_sealed: "plain-key" }, { content_type: "text/html" }, { size_bytes: 2097153 }, { name: "" }]) {
          expect(await asActor(db, service, (c) => attempt(c, ...(add({ object_key: "ff2", ...bad }) as [string, unknown[]])))).toMatchObject({ ok: false, code: "23514" });
        }
      } finally {
        await db.pool.query("delete from finding_files");
      }
    });
  });

  describe("engagement_tester_access (172)", () => {
    it("are service-role-only, one live row per tester, and never the customer", async () => {
      const ADD = "insert into engagement_tester_access (engagement_id, owner, tester_id, ends_at) values ($1, $2, $3, now() + interval '1 day')";
      await seededEngagement(
        "ref-tester",
        async (eng) => {
          await db.pool.query(ADD, [eng, A, B]);
        },
        async (eng) => {
          await expectServiceRoleOnly(["engagement_tester_access"]);
          expect(await asActor(db, service, (c) => attempt(c, ADD, [eng, A, B]))).toMatchObject({ ok: false, code: "23505" });
          expect(await asActor(db, service, (c) => attempt(c, ADD, [eng, A, A]))).toMatchObject({ ok: false, code: "23514" });
          await asActor(db, service, async (c) => {
            await c.query("update engagement_tester_access set removed_at = now()");
            expect(await attempt(c, ADD, [eng, A, B])).toMatchObject({ ok: true });
          });
        },
      );
    });
  });

  describe("engagement_secrets", () => {
    it("are service-role-only, and the database refuses one that isn't sealed or only half erased", async () => {
      await seededEngagement(
        "ref-secret",
        async (eng) => {
          await db.pool.query("insert into engagement_secrets (engagement_id, owner, kind, host, label, secret_sealed) values ($1, $2, 'found', 'a.example', 'L', 'enc:v1:a:b:c')", [eng, A]);
        },
        async (eng) => {
          await expectServiceRoleOnly(["engagement_secrets"]);
          const plain = "insert into engagement_secrets (engagement_id, owner, kind, host, label, secret_sealed) values ($1, $2, 'found', 'a.example', 'L', 'Winter2026!')";
          expect(await asActor(db, service, (c) => attempt(c, plain, [eng, A]))).toMatchObject({ ok: false, code: "23514" });
          expect(await asActor(db, service, (c) => attempt(c, "update engagement_secrets set erased_at = now()"))).toMatchObject({ ok: false, code: "23514" });
          expect(await asActor(db, service, (c) => attempt(c, "update engagement_secrets set erased_at = now(), secret_sealed = null, username_sealed = null"))).toMatchObject({ ok: true });
        },
      );
    });
  });

  describe("engagement_requests, engagement_quotes, engagement_messages and engagement_alerts", () => {
    it("are service-role-only, with one open request an account and each alert once", async () => {
      await seededEngagement(
        "ref-talk",
        async (eng) => {
          await db.pool.query("insert into engagement_requests (owner, organisation, systems, goal) values ($1, 'Acme', '{a.example}', 'G')", [A]);
          await db.pool.query("insert into engagement_quotes (request_id, owner, reference, scan_profile, systems, includes, days, price_pence, vat, valid_until, sent_by) select id, owner, 'R', 'safe', systems, 'I', 1, 100, 'none', current_date, owner from engagement_requests where owner = $1", [A]);
          await db.pool.query("insert into engagement_messages (engagement_id, owner, from_team, body) values ($1, $2, false, 'Hello')", [eng, A]);
          await db.pool.query("insert into engagement_alerts (engagement_id, owner, event) values ($1, $2, 'stopped')", [eng, A]);
        },
        async (eng) => {
          await expectServiceRoleOnly(["engagement_requests", "engagement_quotes", "engagement_messages", "engagement_alerts"]);
          const again = (sql: string, params: unknown[]) => asActor(db, service, (c) => attempt(c, sql, params));
          expect(await again("insert into engagement_requests (owner, organisation, systems, goal) values ($1, 'Acme', '{b.example}', 'G')", [A])).toMatchObject({ ok: false, code: "23505" });
          expect(await again("insert into engagement_requests (owner, organisation, systems, goal, status) values ($1, 'Acme', '{}', 'G', 'cancelled')", [A])).toMatchObject({ ok: false, code: "23514" });
          expect(await again("insert into engagement_alerts (engagement_id, owner, event) values ($1, $2, 'stopped')", [eng, A])).toMatchObject({ ok: false, code: "23505" });
          expect(await again("insert into engagement_alerts (engagement_id, owner, event, subject) values ($1, $2, 'stopped', 'again')", [eng, A])).toMatchObject({ ok: true });
        },
      );
      await db.pool.query("delete from engagement_requests where owner = $1", [A]);
    });
  });

  describe("fix_plans and fix_plan_items", () => {
    it("are service-role-only: owners manage plans and link holders read them through the API", async () => {
      await asActor(db, service, async (c) => {
        const plan = await c.query("insert into fix_plans (owner, target_host, token_hash, expires_at) values ($1, 'a.example', repeat('c', 64), now() + interval '30 days') returning id", [A]);
        await c.query("insert into fix_plan_items (plan_id, check_id, position, severity, title) values ($1, 'headers.hsts', 1, 'medium', 'Missing HSTS')", [plan.rows[0].id]);
      });
      for (const table of ["fix_plans", "fix_plan_items"]) {
        expect(await count(asA, `select 1 from ${table}`)).toBe(0);
        expect(await count(anon, `select 1 from ${table}`)).toBe(0);
      }
      const ins = "insert into fix_plans (owner, target_host, token_hash, expires_at) values (gen_random_uuid(), 'x', repeat('d', 64), now() + interval '1 day')";
      expect((await asActor(db, asA, (c) => attempt(c, ins))).ok).toBe(false);
      expect((await asActor(db, anon, (c) => attempt(c, ins))).ok).toBe(false);
    });
  });

  describe("instant_check_scores and the benchmark functions", () => {
    it("are service-role-only: no one else can read the scores or call the count functions", async () => {
      await asActor(db, service, async (c) => {
        await c.query("insert into instant_check_scores (score) values (70)");
      });
      expect(await count(asA, "select 1 from instant_check_scores")).toBe(0);
      expect(await count(anon, "select 1 from instant_check_scores")).toBe(0);
      expect((await asActor(db, anon, (c) => attempt(c, "insert into instant_check_scores (score) values (1)"))).ok).toBe(false);
      expect((await asActor(db, asA, (c) => attempt(c, "select * from instant_check_score_counts(50, 90)"))).ok).toBe(false);
      expect((await asActor(db, anon, (c) => attempt(c, "select * from scan_score_counts(50, 90, null)"))).ok).toBe(false);
    });
  });

  describe("trust_documents and trust_document_requests", () => {
    it("are service-role-only: owners manage documents and visitors request them through the API", async () => {
      await asActor(db, service, async (c) => {
        const doc = await c.query("insert into trust_documents (owner, target_host, title, kind, object_key, size_bytes, sha256) values ($1, 'a.example', 'CE', 'cyber_essentials', 'k/rls-test.pdf', 10, repeat('e', 64)) returning id", [A]);
        await c.query("insert into trust_document_requests (document_id, requester_name, requester_email) values ($1, 'Sam', 'sam@example.com')", [doc.rows[0].id]);
      });
      for (const table of ["trust_documents", "trust_document_requests"]) {
        expect(await count(asA, `select 1 from ${table}`)).toBe(0);
        expect(await count(anon, `select 1 from ${table}`)).toBe(0);
      }
      const ins = "insert into trust_documents (owner, target_host, title, kind, object_key, size_bytes, sha256) values (gen_random_uuid(), 'x', 't', 'other', 'k/x.pdf', 1, repeat('f', 64))";
      expect((await asActor(db, asA, (c) => attempt(c, ins))).ok).toBe(false);
      expect((await asActor(db, anon, (c) => attempt(c, ins))).ok).toBe(false);
    });
  });

  describe("agent_devices and agent_inventories", () => {
    it("are service-role-only: owners manage devices and agents report through the API", async () => {
      await asActor(db, service, async (c) => {
        const dev = await c.query("insert into agent_devices (owner, name, token_hash, token_prefix) values ($1, 'Reception PC', repeat('e', 64), 'hcd_abcdefgh') returning id", [A]);
        await c.query("insert into agent_inventories (device_id, owner, inventory) values ($1, $2, '{}'::jsonb)", [dev.rows[0].id, A]);
      });
      for (const table of ["agent_devices", "agent_inventories", "agent_device_days"]) {
        expect(await count(asA, `select 1 from ${table}`)).toBe(0);
        expect(await count(anon, `select 1 from ${table}`)).toBe(0);
      }
      const ins = "insert into agent_devices (owner, name, token_hash, token_prefix) values (gen_random_uuid(), 'x', repeat('f', 64), 'hcd_x')";
      expect((await asActor(db, asA, (c) => attempt(c, ins))).ok).toBe(false);
      expect((await asActor(db, anon, (c) => attempt(c, ins))).ok).toBe(false);
    });

    it("refuses a token hash that isn't a SHA-256 hex digest and an unknown patch status", async () => {
      const bad = await asActor(db, service, (c) => attempt(c, "insert into agent_devices (owner, name, token_hash, token_prefix) values ($1, 'x', 'hcd_plaintext', 'hcd_x')", [A]));
      expect(bad.ok).toBe(false);
      const status = await asActor(db, service, (c) =>
        attempt(c, "insert into agent_devices (owner, name, token_hash, token_prefix, patch_status) values ($1, 'x', repeat('9', 64), 'hcd_x', 'great')", [A])
      );
      expect(status.ok).toBe(false);
    });
  });

  describe("finding_assignments", () => {
    it("is service-role-only: read and written through /api/findings/assign", async () => {
      await asActor(db, service, async (c) => {
        await c.query("insert into finding_assignments (owner, target_host, check_id, assignee) values ($1, 'a.example', 'headers.hsts', $1) on conflict do nothing", [A]);
      });
      expect(await count(asA, "select 1 from finding_assignments")).toBe(0);
      expect(await count(anon, "select 1 from finding_assignments")).toBe(0);
      const ins = "insert into finding_assignments (owner, target_host, check_id, assignee) values (gen_random_uuid(), 'x', 'y', gen_random_uuid())";
      expect((await asActor(db, asA, (c) => attempt(c, ins))).ok).toBe(false);
    });
  });

  describe("finding workflow (091)", () => {
    it("keeps finding_work_status service-role-only: read and written through the API", async () => {
      await asActor(db, service, async (c) => {
        await c.query("insert into finding_work_status (owner, target_host, check_id, status, set_by) values ($1, 'a.test', 'c.1', 'in_progress', $1) on conflict do nothing", [A]);
      });
      for (const actor of [asA, asM, asB, anon]) expect(await count(actor, "select 1 from finding_work_status")).toBe(0);
      const ins = "insert into finding_work_status (owner, target_host, check_id, status) values ($1, 'x.test', 'y', 'mitigated')";
      expect((await asActor(db, asA, (c) => attempt(c, ins, [A]))).ok).toBe(false);
      expect((await asActor(db, anon, (c) => attempt(c, ins, [A]))).ok).toBe(false);
    });

    it("refuses an unknown work status and an empty comment, even from the service role", async () => {
      await asActor(db, service, async (c) => {
        expect((await attempt(c, "insert into finding_work_status (owner, target_host, check_id, status) values ($1, 'z.test', 'z', 'fixed')", [A])).ok).toBe(false);
        expect((await attempt(c, "insert into finding_comments (owner, target_host, check_id, body) values ($1, 'z.test', 'z', '   ')", [A])).ok).toBe(false);
        expect((await attempt(c, "insert into finding_comments (owner, target_host, check_id, body) values ($1, 'z.test', 'z', repeat('x', 2001))", [A])).ok).toBe(false);
      });
    });

    it("accepts not_applicable as a triage state", async () => {
      await asActor(db, service, async (c) => {
        const r = await attempt(c, "insert into finding_triage (owner, target_host, check_id, state, reason) values ($1, 'na.test', 'c.na', 'not_applicable', 'internal only')", [A]);
        expect(r.ok, `insert failed: ${r.code}`).toBe(true);
        expect((await attempt(c, "insert into finding_triage (owner, target_host, check_id, state, reason) values ($1, 'na.test', 'c.bad', 'mitigated', 'nope')", [A])).ok).toBe(false);
      });
    });

    it("shows comments to the owner's team members read-only, and to no other account", async () => {
      expect(await count(asM, "select 1 from finding_comments where owner = $1", [A])).toBeGreaterThan(0);
      expect(await count(asM, "select 1 from finding_comments where owner = $1", [B])).toBe(0);
      expect(await count(asB, "select 1 from finding_comments where owner = $1", [A])).toBe(0);
      await asActor(db, asM, async (c) => {
        expect((await attempt(c, "insert into finding_comments (owner, target_host, check_id, author, body) values ($1, 'a.test', 'c.1', $2, 'hi')", [A, M])).ok).toBe(false);
        const del = await attempt(c, "delete from finding_comments where owner = $1", [A]);
        expect(del.ok ? del.rowCount : 0).toBe(0);
      });
    });
  });

  describe("workspace_connections", () => {
    it("is service-role-only: it holds a sealed refresh token no browser may read", async () => {
      await asActor(db, service, async (c) => {
        await c.query("insert into workspace_connections (owner, refresh_token) values ($1, 'enc:v1:test') on conflict (owner) do nothing", [A]);
      });
      expect(await count(asA, "select 1 from workspace_connections")).toBe(0);
      expect(await count(anon, "select 1 from workspace_connections")).toBe(0);
      const ins = "insert into workspace_connections (owner, refresh_token) values (gen_random_uuid(), 'x')";
      expect((await asActor(db, asA, (c) => attempt(c, ins))).ok).toBe(false);
    });
  });

  describe("security_profiles", () => {
    it("is service-role-only: the owner manages it through the API, and nobody reads it directly", async () => {
      expect(await count(asA, "select 1 from security_profiles")).toBe(0);
      expect(await count(anon, "select 1 from security_profiles")).toBe(0);
      expect(await count(service, "select 1 from security_profiles")).toBeGreaterThan(0);
      const ins = "insert into security_profiles (owner, target_host, slug) values (gen_random_uuid(), 'x.example', 'abcdefghijkl')";
      expect((await asActor(db, asA, (c) => attempt(c, ins))).ok).toBe(false);
      expect((await asActor(db, anon, (c) => attempt(c, ins))).ok).toBe(false);
    });
  });

  describe("email_events", () => {
    it("is service-role-only: owners and anon can neither read nor write it", async () => {
      expect(await count(asA, "select 1 from email_events")).toBe(0);
      expect(await count(anon, "select 1 from email_events")).toBe(0);
      const ins = "insert into email_events (recipient_domain, subject, status) values ('x.test', 's', 'sent')";
      expect((await asActor(db, asA, (c) => attempt(c, ins))).ok).toBe(false);
      expect((await asActor(db, anon, (c) => attempt(c, ins))).ok).toBe(false);
      expect(await count(service, "select 1 from email_events")).toBeGreaterThan(0);
    });
  });

  describe("scan_results", () => {
    it("is readable only through an owned scan", async () => {
      expect(await count(asA, "select 1 from scan_results where scan_id = $1", [SCAN_A])).toBe(1);
      expect(await count(asA, "select 1 from scan_results where scan_id = $1", [SCAN_B])).toBe(0);
      expect(await count(anon, "select 1 from scan_results")).toBe(0);
    });

    it("rejects client writes", async () => {
      await asActor(db, asA, async (c) => {
        expect((await attempt(c, "insert into scan_results (scan_id, results) values ($1, '{}')", [SCAN_A])).code).toBe("42501");
        const upd = await attempt(c, "update scan_results set score = 100");
        expect(upd.ok ? upd.rowCount : 0).toBe(0);
        const del = await attempt(c, "delete from scan_results");
        expect(del.ok ? del.rowCount : 0).toBe(0);
      });
    });
  });

  describe("scans (client-writable)", () => {
    it("lets an owner delete their own scan", async () => {
      await asActor(db, asA, async (c) => {
        const del = await attempt(c, "delete from scans where id = $1", [SCAN_A]);
        expect(del.rowCount).toBe(1);
      });
    });

    // freeTier.ts counts these: deleting a scan must not give another free one.
    it("keeps the job of a scan its owner deletes, without a scan_id", async () => {
      await asActor(db, asA, async (c) => {
        const mine = "select count(*)::int as n from scan_jobs where owner = $1 and scan_id is null";
        await c.query("reset role");
        await c.query("insert into scan_jobs (owner, target_url, scan_id, status) values ($1, 'https://a.test', $2, 'completed')", [A, SCAN_A]);
        const before = (await c.query(mine, [A])).rows[0].n;
        await c.query("set local role authenticated");
        expect((await attempt(c, "delete from scans where id = $1", [SCAN_A])).rowCount).toBe(1);
        expect((await c.query(mine, [A])).rows[0].n).toBe(before + 1);
        expect((await attempt(c, "delete from scan_jobs where owner = $1", [A])).rowCount ?? 0).toBe(0);
      });
    });

    it("cannot delete or update another owner's scan", async () => {
      await asActor(db, asA, async (c) => {
        expect((await attempt(c, "delete from scans where id = $1", [SCAN_B])).rowCount).toBe(0);
        expect((await attempt(c, "update scans set status = 'failed' where id = $1", [SCAN_B])).rowCount).toBe(0);
      });
    });

    it("has no UPDATE policy, so a client cannot change its own scan status", async () => {
      await asActor(db, asA, async (c) => {
        const r = await attempt(c, "update scans set status = 'completed' where id = $1", [SCAN_A]);
        expect(r.rowCount).toBe(0);
      });
    });

    // Only the server starts a scan, through the service role. A row made in the
    // browser could claim to be finished and verified.
    it("does not let a client add a scan", async () => {
      const r = await asActor(db, asA, (c) =>
        attempt(c, "insert into scans (owner, target_url, status, owner_verified) values ($1, 'https://forged.test', 'completed', true) returning id", [A]),
      );
      expect(r.ok).toBe(false);
    });
  });

  describe("monitored_targets (client-writable within plan cap)", () => {
    it("enforces the plan cap on insert (pro = 3, has 1)", async () => {
      await asActor(db, asA, async (c) => {
        expect((await attempt(c, "insert into monitored_targets (owner, target_url) values ($1, 'https://2.test')", [A])).ok).toBe(true);
        expect((await attempt(c, "insert into monitored_targets (owner, target_url) values ($1, 'https://3.test')", [A])).ok).toBe(true);
        const over = await attempt(c, "insert into monitored_targets (owner, target_url) values ($1, 'https://4.test')", [A]);
        expect(over.ok).toBe(false);
        expect(over.code).toBe("42501");
      });
    });

    it("rejects insert for an owner whose plan cap is 1 and is full (B)", async () => {
      const r = await asActor(db, asB, (c) => attempt(c, "insert into monitored_targets (owner, target_url) values ($1, 'https://extra.test')", [B]));
      expect(r.ok).toBe(false);
    });

    it("rejects insert when the user has no active subscription", async () => {
      await db.pool.query("update subscriptions set status = 'cancelled' where owner = $1", [B]);
      await db.pool.query("delete from monitored_targets where owner = $1", [B]);
      try {
        const r = await asActor(db, asB, (c) => attempt(c, "insert into monitored_targets (owner, target_url) values ($1, 'https://n.test')", [B]));
        expect(r.ok).toBe(false);
      } finally {
        await db.pool.query("update subscriptions set status = 'active' where owner = $1", [B]);
        await db.pool.query("insert into monitored_targets (owner, target_url) values ($1, 'https://b.test')", [B]);
      }
    });

    it("doesn't let a customer pause or resume a site (145)", async () => {
      await db.pool.query("update monitored_targets set paused_at = '2027-01-01' where owner = $1", [A]);
      try {
        await asActor(db, asA, async (c) => {
          await attempt(c, "update monitored_targets set paused_at = null, pause_told_at = now(), criticality = 'low' where owner = $1", [A]);
          const { rows } = await c.query("select paused_at, pause_told_at, criticality from monitored_targets where owner = $1", [A]);
          expect(rows.every((r) => r.paused_at !== null && r.pause_told_at === null && r.criticality === "low")).toBe(true);
        });
      } finally {
        await db.pool.query("update monitored_targets set paused_at = null where owner = $1", [A]);
      }
    });

    it("lets only the owner set criticality/environment (067), within the allowed values", async () => {
      await asActor(db, asA, async (c) => {
        expect((await attempt(c, "update monitored_targets set criticality = 'high', environment = 'production' where owner = $1", [A])).rowCount).toBeGreaterThan(0);
        expect((await attempt(c, "update monitored_targets set criticality = 'high' where owner = $1", [B])).rowCount).toBe(0);
        expect((await attempt(c, "update monitored_targets set criticality = 'extreme' where owner = $1", [A])).ok).toBe(false);
        expect((await attempt(c, "update monitored_targets set environment = 'prod' where owner = $1", [A])).ok).toBe(false);
        expect((await attempt(c, "update monitored_targets set environment = null, criticality = 'normal' where owner = $1", [A])).ok).toBe(true);
      });
    });

    it("lets an owner update/delete their own target but not another's, nor re-home it", async () => {
      await asActor(db, asA, async (c) => {
        expect((await attempt(c, "update monitored_targets set scan_profile = 'safe' where owner = $1", [A])).rowCount).toBeGreaterThan(0);
        expect((await attempt(c, "update monitored_targets set scan_profile = 'safe' where owner = $1", [B])).rowCount).toBe(0);
        expect((await attempt(c, "delete from monitored_targets where owner = $1", [B])).rowCount).toBe(0);
        const rehome = await attempt(c, "update monitored_targets set owner = $1 where owner = $2", [B, A]);
        expect(rehome.ok).toBe(false);
        expect((await attempt(c, "delete from monitored_targets where owner = $1", [A])).rowCount).toBeGreaterThan(0);
      });
    });
  });

  describe("api_keys (owner can read/revoke/delete, never create)", () => {
    it("rejects client inserts", async () => {
      const r = await asActor(db, asA, (c) => attempt(c, "insert into api_keys (owner, name, key_hash, key_prefix) values ($1, 'k', 'h2', 'p2')", [A]));
      expect(r.ok).toBe(false);
    });

    it("lets an owner revoke and delete only their own keys", async () => {
      await asActor(db, asA, async (c) => {
        expect((await attempt(c, "update api_keys set revoked_at = now() where owner = $1", [A])).rowCount).toBe(1);
        expect((await attempt(c, "update api_keys set revoked_at = now() where owner = $1", [B])).rowCount).toBe(0);
        expect((await attempt(c, "update api_keys set owner = $1 where owner = $2", [B, A])).ok).toBe(false);
        expect((await attempt(c, "delete from api_keys where owner = $1", [B])).rowCount).toBe(0);
        expect((await attempt(c, "delete from api_keys where owner = $1", [A])).rowCount).toBe(1);
      });
    });
  });

  describe("users", () => {
    it("lets a user read only their own profile (plus their team owner's)", async () => {
      const ids = await asActor(db, asA, async (c) => (await c.query("select id from users")).rows.map((r) => r.id));
      expect(ids).toEqual([A]);
      const mIds = (await asActor(db, asM, async (c) => (await c.query("select id from users order by id")).rows.map((r) => r.id))).sort();
      expect(mIds).toEqual([A, M].sort());
    });

    it("lets a user edit their profile but never grant themselves admin", async () => {
      await asActor(db, asB, async (c) => {
        expect((await attempt(c, "update users set full_name = 'Bee' where id = $1", [B])).rowCount).toBe(1);
        const esc = await attempt(c, "update users set is_admin = true where id = $1", [B]);
        expect(esc.ok).toBe(false);
        expect(esc.code).toBe("42501");
        expect((await attempt(c, "update users set full_name = 'x' where id = $1", [A])).rowCount).toBe(0);
        expect((await attempt(c, "insert into users (id, email) values (gen_random_uuid(), 'new@x.test')")).ok).toBe(false);
        // Invitations and training access find people by email, so it isn't theirs to change.
        for (const column of ["email", "stripe_customer_id", "terms_version", "terms_accepted_at"]) {
          const value = column === "terms_accepted_at" ? "2026-01-01" : "someone.else@x.test";
          const r = await attempt(c, `update users set ${column} = '${value}' where id = $1`, [B]);
          expect(r.ok, column).toBe(false);
          expect(r.code, column).toBe("42501");
        }
      });
    });

    it("shows anon nothing", async () => {
      expect(await count(anon, "select 1 from users")).toBe(0);
    });
  });

  describe("team member (read-only access to the owner's data)", () => {
    it("reads the owner's scans, results and monitored targets", async () => {
      expect(await count(asM, "select 1 from scans where owner = $1", [A])).toBeGreaterThan(0);
      expect(await count(asM, "select 1 from scan_results where scan_id = $1", [SCAN_A])).toBe(1);
      expect(await count(asM, "select 1 from monitored_targets where owner = $1", [A])).toBeGreaterThan(0);
    });

    it("reads the owner's questionnaires and answers, but cannot change them", async () => {
      expect(await count(asM, "select 1 from questionnaires where owner = $1", [A])).toBeGreaterThan(0);
      expect(await count(asM, "select 1 from questionnaire_answers where owner = $1", [A])).toBeGreaterThan(0);
      expect(await count(asM, "select 1 from questionnaires where owner = $1", [B])).toBe(0);
      await asActor(db, asM, async (c) => {
        const upd = await attempt(c, "update questionnaire_answers set status = 'rejected' where owner = $1", [A]);
        expect(upd.ok ? upd.rowCount : 0).toBe(0);
        expect((await attempt(c, "insert into questionnaires (owner, name, source_format, question_column) values ($1, 'x.csv', 'csv', 0)", [A])).ok).toBe(false);
      });
    });

    it("reads the owner's kit items and kit alerts, but cannot change them", async () => {
      expect(await count(asM, "select 1 from kit_items where owner = $1", [A])).toBeGreaterThan(0);
      expect(await count(asM, "select 1 from emerging_threat_alerts where owner = $1 and kit_item_id is not null", [A])).toBe(1);
      expect(await count(asM, "select 1 from kit_items where owner = $1", [B])).toBe(0);
      expect(await count(asM, "select 1 from emerging_threat_alerts where owner = $1", [B])).toBe(0);
      await asActor(db, asM, async (c) => {
        const upd = await attempt(c, "update emerging_threat_alerts set patched_on = current_date where owner = $1", [A]);
        expect(upd.ok ? upd.rowCount : 0).toBe(0);
        const del = await attempt(c, "delete from kit_items where owner = $1", [A]);
        expect(del.ok ? del.rowCount : 0).toBe(0);
        expect((await attempt(c, "insert into kit_items (owner, catalogue_id) values ($1, 'qnap-qts')", [A])).ok).toBe(false);
      });
    });

    it("does not read other owners' data or the owner's non-shared tables", async () => {
      expect(await count(asM, "select 1 from scans where owner = $1", [B])).toBe(0);
      expect(await count(asM, "select 1 from subscriptions")).toBe(0);
      expect(await count(asM, "select 1 from api_keys")).toBe(0);
    });

    it("cannot write the owner's scans", async () => {
      await asActor(db, asM, async (c) => {
        expect((await attempt(c, "delete from scans where owner = $1", [A])).rowCount).toBe(0);
        expect((await attempt(c, "insert into scans (owner, target_url) values ($1, 'https://x.test')", [A])).ok).toBe(false);
      });
    });
  });

  describe("asset register (095)", () => {
    const T = "eeeeeeee-0000-0000-0000-000000000005"; // admin on A's team
    const asT: Actor = { role: "authenticated", uid: T };
    const TABLES = ["assets", "asset_sources", "asset_events"];
    const deviceOf = (table: string) =>
      table === "assets" ? "select 1 from assets where owner = $1 and kind = 'device'" : `select 1 from ${table} t join assets a on a.id = t.asset_id where t.owner = $1 and a.kind = 'device'`;

    beforeAll(async () => {
      await db.pool.query("insert into auth.users (id, email) values ($1, 't@x.test')", [T]);
      await db.pool.query("insert into team_members (team_id, user_id, role) values ('dddddddd-0000-0000-0000-000000000004', $1, 'admin')", [T]);
    });

    it("lets the owner read their own device rows", async () => {
      for (const table of TABLES) expect(await count(asA, deviceOf(table), [A])).toBe(1);
    });

    it.each([
      ["a team member", asM],
      ["a team admin", asT],
    ])("shows %s the owner's web hosts but never their devices", async (_who, actor) => {
      for (const table of TABLES) {
        expect(await count(actor, `select 1 from ${table} where owner = $1`, [A])).toBe(1);
        expect(await count(actor, deviceOf(table), [A])).toBe(0);
        expect(await count(actor, `select 1 from ${table} where owner = $1`, [B])).toBe(0);
      }
    });

    it("doesn't leak a device through the helper function", async () => {
      const { rows } = await db.pool.query("select id from assets where owner = $1 and kind = 'device'", [A]);
      const web = await db.pool.query("select id from assets where owner = $1 and kind = 'web_host'", [A]);
      const can = (actor: Actor, id: string) => asActor(db, actor, async (c) => (await c.query("select public.caller_can_view_asset($1) as ok", [id])).rows[0].ok);
      expect(await can(asA, rows[0].id)).toBe(true);
      expect(await can(asM, rows[0].id)).toBe(false);
      expect(await can(asM, web.rows[0].id)).toBe(true);
      expect(await can(asB, web.rows[0].id)).toBe(false);
    });

    it("lets no client write, not even a team admin (edits go through the API)", async () => {
      for (const actor of [asA, asM, asT]) {
        await asActor(db, actor, async (c) => {
          const upd = await attempt(c, "update assets set criticality = 'high' where owner = $1", [A]);
          expect(upd.ok ? upd.rowCount : 0).toBe(0);
          const del = await attempt(c, "delete from asset_events where owner = $1", [A]);
          expect(del.ok ? del.rowCount : 0).toBe(0);
          expect((await attempt(c, "insert into assets (owner, kind, asset_key, label) values ($1, 'web_host', 'forged.test', 'forged.test')", [A])).ok).toBe(false);
        });
      }
      const { rows } = await db.pool.query("select count(*)::int n from assets where owner = $1 and criticality = 'high'", [A]);
      expect(rows[0].n).toBe(0);
    });

    it("leaves nothing behind when the account is erased", async () => {
      const owner = randomUUID();
      const q = (sql: string, p: unknown[] = []) => db.pool.query(sql, p);
      await q("insert into auth.users (id, email) values ($1, $2)", [owner, `${owner}@x.test`]);
      const asset = await q("insert into assets (owner, kind, asset_key, label) values ($1, 'web_host', 'gone.test', 'gone.test') returning id", [owner]);
      await q("insert into asset_sources (asset_id, owner, source, source_id) values ($1, $2, 'easm', 'gone.test')", [asset.rows[0].id, owner]);
      await q("insert into asset_events (asset_id, owner, kind) values ($1, $2, 'first_seen')", [asset.rows[0].id, owner]);
      await q("insert into asset_sync_runs (owner, source, last_ok_at) values ($1, 'easm', now())", [owner]);
      await q("insert into asset_list_checks (owner, day, list, ok) values ($1, current_date, 'estate_map', true)", [owner]);
      await q("delete from auth.users where id = $1", [owner]);
      for (const table of [...TABLES, "asset_sync_runs", "asset_list_checks"]) {
        const { rows } = await q(`select count(*)::int n from ${table} where owner = $1`, [owner]);
        expect(rows[0].n, table).toBe(0);
      }
    });
  });

  describe("phishing awareness (089)", () => {
    const PH_AUTH = "a4000000-0000-0000-0000-000000000001";
    const PH_TPL = "a4000000-0000-0000-0000-000000000002";
    const PH_CAMP = "a4000000-0000-0000-0000-000000000003";
    const PH_REC = "a4000000-0000-0000-0000-000000000004";
    const PH_RULE = "a4000000-0000-0000-0000-000000000005";
    const HASH = "a".repeat(64);
    const TABLES = [
      "phishing_authorizations", "phishing_templates", "phishing_campaigns", "phishing_recipients",
      "phishing_events", "training_rules", "training_assignments",
    ];

    beforeAll(async () => {
      // Seeded as the superuser: asActor rolls back when it finishes.
      {
        const c = db.pool;
        await c.query(
          "insert into phishing_authorizations (id, owner, authorised_by_name, authorised_by_email, domains, window_start, window_end, signed_at, expires_at) values ($1, $2, 'Pat Owner', 'pat@a.test', '{a.test}', now(), now() + interval '30 days', now(), now() + interval '60 days')",
          [PH_AUTH, A],
        );
        await c.query(
          "insert into phishing_templates (id, owner, name, subject, sender_name, sender_local_part, body_html, body_text, lesson_clues, status, created_by, approved_by, reviewed_by) values ($1, $2, 'T', 'S', 'HR', 'hr-team', '<p>x</p>', 'x', '{\"A clue to spot\"}', 'approved', $2, $3, $3)",
          [PH_TPL, A, M],
        );
        await c.query(
          "insert into phishing_campaigns (id, owner, authorization_id, template_id, template_version, name, window_start, window_end) values ($1, $2, $3, $4, 1, 'Q4', now(), now() + interval '7 days')",
          [PH_CAMP, A, PH_AUTH, PH_TPL],
        );
        await c.query("insert into phishing_recipients (id, campaign_id, owner, email, token_hash) values ($1, $2, $3, 'ann@a.test', $4)", [PH_REC, PH_CAMP, A, HASH]);
        await c.query("insert into phishing_events (recipient_id, campaign_id, owner, type, ua_class) values ($1, $2, $3, 'clicked', 'desktop')", [PH_REC, PH_CAMP, A]);
        await c.query(
          "insert into training_rules (id, owner, trigger, course_id, required, due_days, reminder_days, escalate_to_name, escalate_to_email) values ($1, $2, 'clicked', 'practice-email-refresher', true, 14, '{3,7}', 'Pat', 'pat@a.test')",
          [PH_RULE, A],
        );
        await c.query("insert into training_assignments (owner, recipient_email, course_id, rule_id, campaign_id, required) values ($1, 'ann@a.test', 'practice-email-refresher', $2, $3, true)", [A, PH_RULE, PH_CAMP]);
      }
    });

    it.each(TABLES)("%s is service-role-only: no owner, team member or anon reads or writes", async (table) => {
      expect(await count(service, `select 1 from ${table} where owner = $1`, [A])).toBeGreaterThan(0);
      for (const actor of [asA, asM, asB, anon]) expect(await count(actor, `select 1 from ${table}`)).toBe(0);
      const upd = await asActor(db, asA, (c) => attempt(c, `update ${table} set owner = owner where owner = $1`, [A]));
      expect(upd.ok ? upd.rowCount : 0).toBe(0);
      const del = await asActor(db, asA, (c) => attempt(c, `delete from ${table} where owner = $1`, [A]));
      expect(del.ok ? del.rowCount : 0).toBe(0);
      expect(await count(service, `select 1 from ${table} where owner = $1`, [A])).toBeGreaterThan(0);
    });

    it("refuses client inserts", async () => {
      const ins = "insert into training_rules (owner, trigger, course_id) values ($1, 'everyone', 'spotting-phishing')";
      expect((await asActor(db, asA, (c) => attempt(c, ins, [A]))).ok).toBe(false);
      expect((await asActor(db, anon, (c) => attempt(c, ins, [A]))).ok).toBe(false);
    });

    it("enforces two-person approval unless the sole-approver exception is recorded", async () => {
      const ins = (approvedBy: string, sole: boolean) =>
        asActor(db, service, (c) =>
          attempt(c, "insert into phishing_templates (owner, name, subject, sender_name, sender_local_part, body_html, body_text, lesson_clues, status, created_by, approved_by, sole_approver) values ($1, 'T', 'S', 'HR', 'hr', '<p>x</p>', 'x', '{\"A clue to spot\"}', 'approved', $1, $2, $3)", [A, approvedBy, sole]),
        );
      expect((await ins(A, false)).ok).toBe(false);
      expect((await ins(A, true)).ok).toBe(true);
      expect((await ins(M, false)).ok).toBe(true);
    });

    it("refuses approval without a lesson, and a sender address with a domain", async () => {
      const noLesson = await asActor(db, service, (c) =>
        attempt(c, "insert into phishing_templates (owner, name, subject, sender_name, sender_local_part, body_html, body_text, status, created_by, approved_by) values ($1, 'T', 'S', 'HR', 'hr', 'x', 'x', 'approved', $1, $2)", [A, M]),
      );
      expect(noLesson.ok).toBe(false);
      const withDomain = await asActor(db, service, (c) =>
        attempt(c, "insert into phishing_templates (owner, name, subject, sender_name, sender_local_part, body_html, body_text) values ($1, 'T', 'S', 'HR', 'hr@evil.test', 'x', 'x')", [A]),
      );
      expect(withDomain.ok).toBe(false);
    });

    it("stores only token hashes, one event per type, and no unknown event", async () => {
      const raw = await asActor(db, service, (c) => attempt(c, "insert into phishing_recipients (campaign_id, owner, email, token_hash) values ($1, $2, 'bob@a.test', 'r.plain-token')", [PH_CAMP, A]));
      expect(raw.ok).toBe(false);
      const dup = await asActor(db, service, (c) => attempt(c, "insert into phishing_events (recipient_id, campaign_id, owner, type) values ($1, $2, $3, 'clicked')", [PH_REC, PH_CAMP, A]));
      expect(dup.ok).toBe(false);
      const odd = await asActor(db, service, (c) => attempt(c, "insert into phishing_events (recipient_id, campaign_id, owner, type) values ($1, $2, $3, 'typed_password')", [PH_REC, PH_CAMP, A]));
      expect(odd.ok).toBe(false);
    });

    it("needs a due date on required rules, a reason with a waiver, and one open assignment per person and course", async () => {
      const noDue = await asActor(db, service, (c) => attempt(c, "insert into training_rules (owner, trigger, course_id, required) values ($1, 'clicked', 'x', true)", [A]));
      expect(noDue.ok).toBe(false);
      const noReason = await asActor(db, service, (c) => attempt(c, "update training_assignments set waived_at = now() where owner = $1", [A]));
      expect(noReason.ok).toBe(false);
      const second = await asActor(db, service, (c) => attempt(c, "insert into training_assignments (owner, recipient_email, course_id) values ($1, 'ANN@a.test', 'practice-email-refresher')", [A]));
      expect(second.ok).toBe(false);
      const [waived, again] = await asActor(db, service, async (c) => [
        await attempt(c, "update training_assignments set waived_at = now(), waived_reason = 'Long-term leave' where owner = $1", [A]),
        await attempt(c, "insert into training_assignments (owner, recipient_email, course_id) values ($1, 'ann@a.test', 'practice-email-refresher')", [A]),
      ]);
      expect(waived.ok).toBe(true);
      expect(again.ok).toBe(true);
    });

    it("keeps a template a campaign sent, and cascades the rest from the account", async () => {
      const del = await asActor(db, service, (c) => attempt(c, "delete from phishing_templates where id = $1", [PH_TPL]));
      expect(del.ok).toBe(false);
    });
  });

  describe("threat catalogue (090)", () => {
    const PUB = "a5000000-0000-0000-0000-000000000001";
    const DRAFT = "a5000000-0000-0000-0000-000000000002";
    const RETIRED = "a5000000-0000-0000-0000-000000000003";
    const CHILDREN = ["threat_cves", "threat_versions", "threat_guidance", "threat_sources"];
    const SERVICE_ONLY_CHILDREN = ["threat_match_rules", "threat_safe_checks"];

    beforeAll(async () => {
      const c = db.pool;
      await c.query(
        "insert into threats (id, slug, name, status, current_version, published_at) values ($1, 'pub-threat', 'Published', 'published', 1, now()), ($2, 'draft-threat', 'Draft', 'draft', 0, null), ($3, 'old-threat', 'Retired', 'retired', 1, now())",
        [PUB, DRAFT, RETIRED],
      );
      for (const t of [PUB, DRAFT, RETIRED]) {
        await c.query("insert into threat_cves (threat_id, cve_id) values ($1, 'CVE-2099-1')", [t]);
        await c.query("insert into threat_guidance (threat_id, kind, text) values ($1, 'fix', 'Install the update')", [t]);
        await c.query("insert into threat_sources (threat_id, kind, url, title) values ($1, 'vendor', 'https://vendor.test/advisory', 'Advisory')", [t]);
        await c.query("insert into threat_match_rules (threat_id, rule) values ($1, '{}'::jsonb)", [t]);
        await c.query("insert into threat_safe_checks (threat_id, check_key) values ($1, 'http.banner')", [t]);
      }
      await c.query("insert into threat_advisory_facts (cve_id, feed, advisory_url, advisory_title, signal, score) values ('CVE-2099-1', 'msrc', 'https://vendor.test/advisory', 'Advisory', 'critical', 9.8)");
      await c.query("insert into exploited_vulnerabilities (cve_id, product, date_added) values ('CVE-2099-10001', 'Mitel MiCollab', '2026-12-18')");
      await c.query("insert into threat_versions (threat_id, version, snapshot) values ($1, 1, '{}'::jsonb), ($2, 1, '{}'::jsonb)", [PUB, RETIRED]);
    });

    it("shows signed-in users only published threats, never drafts or retired ones", async () => {
      for (const actor of [asA, asB, asM]) {
        const ids = await asActor(db, actor, async (c) => (await c.query("select id from threats")).rows.map((r) => r.id));
        expect(ids).toEqual([PUB]);
      }
      expect(await count(anon, "select 1 from threats")).toBe(0);
      // Not the threat the tracker rows above hang from.
      expect(await count(service, `select 1 from threats where id <> '${THREAT_T}'`)).toBe(3);
    });

    it.each(CHILDREN)("%s is readable only for published threats", async (table) => {
      for (const actor of [asA, asB, asM]) {
        const ids = await asActor(db, actor, async (c) => (await c.query(`select distinct threat_id from ${table}`)).rows.map((r) => r.threat_id));
        expect(ids).toEqual([PUB]);
      }
      expect(await count(anon, `select 1 from ${table}`)).toBe(0);
    });

    it.each(SERVICE_ONLY_CHILDREN)("%s is service-role-only, even for a published threat", async (table) => {
      for (const actor of [asA, asB, asM, anon]) expect(await count(actor, `select 1 from ${table}`)).toBe(0);
      expect(await count(service, `select 1 from ${table}`)).toBe(3);
    });

    it("keeps the advisory details (102) service-role-only, even for a published threat's CVE", async () => {
      for (const actor of [asA, asB, asM, anon]) expect(await count(actor, "select 1 from threat_advisory_facts")).toBe(0);
      expect(await count(service, "select 1 from threat_advisory_facts")).toBe(1);
      const ins = "insert into threat_advisory_facts (cve_id, feed, advisory_url, advisory_title, signal) values ('CVE-2099-2', 'msrc', 'https://vendor.test/a', 'A', 'critical')";
      for (const actor of [asA, anon]) expect((await asActor(db, actor, (c) => attempt(c, ins))).ok).toBe(false);
      const upd = await asActor(db, asA, (c) => attempt(c, "update threat_advisory_facts set score = 1"));
      expect(upd.ok ? upd.rowCount : 0).toBe(0);
    });

    it("keeps changes and who was told about them (123) service-role-only", async () => {
      const { rows } = await db.pool.query("insert into threat_changes (threat_id, cve_id, kind, change_key) values ($1, 'CVE-2099-1', 'likelihood', '0.4') returning id", [PUB]);
      await db.pool.query("insert into threat_change_alerts (change_id, owner) values ($1, $2)", [rows[0].id, A]);
      for (const table of ["threat_changes", "threat_change_alerts"]) {
        expect(await count(service, `select 1 from ${table}`)).toBe(1);
        for (const actor of [asA, asB, asM, anon]) expect(await count(actor, `select 1 from ${table}`)).toBe(0);
      }
      const again = "insert into threat_changes (threat_id, cve_id, kind, change_key) values ($1, 'CVE-2099-1', 'likelihood', '0.4')";
      await expect(db.pool.query(again, [PUB])).rejects.toThrow();
    });

    it("keeps the exploited list (110) service-role-only, one row per CVE", async () => {
      const ins = (cve: string) => `insert into exploited_vulnerabilities (cve_id, product, date_added) values ('${cve}', 'Mitel MiCollab', '2026-12-18')`;
      expect(await count(service, "select 1 from exploited_vulnerabilities")).toBe(1);
      expect((await asActor(db, service, (c) => attempt(c, ins("CVE-2099-10002")))).ok).toBe(true);
      // Not a CVE, a CVE number that is too short, and one already listed.
      for (const bad of ["not-a-cve", "CVE-2099-1", "CVE-2099-10001"]) expect((await asActor(db, service, (c) => attempt(c, ins(bad)))).ok).toBe(false);
      for (const actor of [asA, asB, asM, anon]) {
        expect(await count(actor, "select 1 from exploited_vulnerabilities")).toBe(0);
        expect((await asActor(db, actor, (c) => attempt(c, ins("CVE-2099-10003")))).ok).toBe(false);
      }
    });

    it("refuses every client write", async () => {
      for (const actor of [asA, anon]) {
        expect((await asActor(db, actor, (c) => attempt(c, "insert into threats (slug, name) values ('forged', 'Forged')"))).ok).toBe(false);
        expect((await asActor(db, actor, (c) => attempt(c, "insert into threat_cves (threat_id, cve_id) values ($1, 'CVE-2099-2')", [PUB]))).ok).toBe(false);
        expect((await asActor(db, actor, (c) => attempt(c, "insert into threat_versions (threat_id, version, snapshot) values ($1, 9, '{}')", [PUB]))).ok).toBe(false);
        const upd = await asActor(db, actor, (c) => attempt(c, "update threats set status = 'published' where id = $1", [DRAFT]));
        expect(upd.ok ? upd.rowCount : 0).toBe(0);
        const del = await asActor(db, actor, (c) => attempt(c, "delete from threats where id = $1", [PUB]));
        expect(del.ok ? del.rowCount : 0).toBe(0);
      }
      expect(await count(service, `select 1 from threats where status = 'draft' and id <> '${THREAT_T}'`)).toBe(1);
    });

    it("keeps published versions immutable, unique per threat, and needs a version to publish", async () => {
      const upd = await asActor(db, service, (c) => attempt(c, "update threat_versions set snapshot = '{\"x\":1}' where threat_id = $1", [PUB]));
      expect(upd.ok).toBe(false);
      const dup = await asActor(db, service, (c) => attempt(c, "insert into threat_versions (threat_id, version, snapshot) values ($1, 1, '{}')", [PUB]));
      expect(dup.ok).toBe(false);
      const noVersion = await asActor(db, service, (c) => attempt(c, "update threats set status = 'published' where id = $1", [DRAFT]));
      expect(noVersion.ok).toBe(false);
      const badCve = await asActor(db, service, (c) => attempt(c, "insert into threat_cves (threat_id, cve_id) values ($1, 'cve-1')", [DRAFT]));
      expect(badCve.ok).toBe(false);
      const httpSource = await asActor(db, service, (c) => attempt(c, "insert into threat_sources (threat_id, kind, url, title) values ($1, 'vendor', 'http://x.test', 't')", [DRAFT]));
      expect(httpSource.ok).toBe(false);
    });
  });

  describe("KEV rechecks and alerts (098)", () => {
    it("allows one alert per account per CVE, even from the service role", async () => {
      const r = await asActor(db, service, (c) => attempt(c, "insert into kev_alerts (owner, cve_id) values ($1, 'CVE-2099-9')", [A]));
      expect(r.ok).toBe(false);
      expect(r.code).toBe("23505");
    });

    it("lets exactly one sender claim an unsent alert", async () => {
      await asActor(db, service, async (c) => {
        await c.query("insert into kev_alerts (owner, cve_id) values ($1, 'CVE-2099-50')", [A]);
        const claim = "update kev_alerts set claimed_at = now() where owner = $1 and cve_id = 'CVE-2099-50' and notified_at is null and claimed_at is null returning id";
        expect((await c.query(claim, [A])).rowCount).toBe(1);
        expect((await c.query(claim, [A])).rowCount).toBe(0);
      });
    });

    it("keeps one open recheck per host and reason, and allows a new one once it completes", async () => {
      await asActor(db, service, async (c) => {
        const open = "insert into exposure_rechecks (owner, target_url, target_host, reason) values ($1, 'https://one.test', 'one.test', 'kev') returning id";
        const first = await c.query(open, [A]);
        const dup = await attempt(c, open, [A]);
        expect(dup.ok).toBe(false);
        expect(dup.code).toBe("23505");
        // A different reason for the same host is its own recheck.
        expect((await attempt(c, "insert into exposure_rechecks (owner, target_url, target_host, reason) values ($1, 'https://one.test', 'one.test', 'threat_check')", [A])).ok).toBe(true);
        await c.query("update exposure_rechecks set status = 'completed', completed_at = now() where id = $1", [first.rows[0].id]);
        expect((await attempt(c, open, [A])).ok).toBe(true);
      });
    });

    it("refuses an unknown reason, recheck status or non-web target", async () => {
      await asActor(db, service, async (c) => {
        expect((await attempt(c, "insert into exposure_rechecks (owner, target_url, target_host, reason) values ($1, 'https://x.test', 'x.test', 'exploit')", [A])).code).toBe("23514");
        expect((await attempt(c, "insert into exposure_rechecks (owner, target_url, target_host, reason) values ($1, 'ftp://x.test', 'x.test', 'kev')", [A])).code).toBe("23514");
        expect((await attempt(c, "insert into emerging_threat_alerts (owner, target_host, cve_id, confidence, product, recheck_status) values ($1, 'x.test', 'CVE-2099-51', 'affected', 'p', 'maybe')", [A])).code).toBe("23514");
        expect((await attempt(c, "insert into kev_alerts (owner, cve_id) values ($1, 'not-a-cve')", [A])).code).toBe("23514");
      });
    });

    it("keeps the recheck when its scan job is deleted, unlinking the job", async () => {
      await asActor(db, service, async (c) => {
        const job = await c.query("insert into scan_jobs (owner, target_url) values ($1, 'https://gone.test') returning id", [A]);
        const rc = await c.query("insert into exposure_rechecks (owner, target_url, target_host, reason, scan_job_id) values ($1, 'https://gone.test', 'gone.test', 'kev', $2) returning id", [A, job.rows[0].id]);
        await c.query("delete from scan_jobs where id = $1", [job.rows[0].id]);
        const after = await c.query("select scan_job_id from exposure_rechecks where id = $1", [rc.rows[0].id]);
        expect(after.rows[0].scan_job_id).toBeNull();
      });
    });

    it("shows rechecks and KEV alerts to the owner's team read-only, and to no other account", async () => {
      await asActor(db, asM, async (c) => {
        expect((await c.query("select 1 from exposure_rechecks where owner = $1", [A])).rowCount).toBeGreaterThan(0);
        expect((await c.query("select 1 from kev_alerts where owner = $1", [A])).rowCount).toBeGreaterThan(0);
        expect((await c.query("select 1 from kev_alerts where owner = $1", [B])).rowCount).toBe(0);
        const upd = await attempt(c, "update kev_alerts set notified_at = now() where owner = $1", [A]);
        expect(upd.ok ? upd.rowCount : 0).toBe(0);
        expect((await attempt(c, "insert into kev_alerts (owner, cve_id) values ($1, 'CVE-2099-52')", [A])).ok).toBe(false);
      });
    });
  });

  describe("chat_alert_failures (129)", () => {
    it("is service-role-only, with one row per account and channel", async () => {
      const add = "insert into chat_alert_failures (owner, channel) values ($1, $2)";
      await db.pool.query(add, [A, "slack"]);
      try {
        await expectServiceRoleOnly(["chat_alert_failures"]);
        await expect(db.pool.query(add, [A, "slack"])).rejects.toThrow();
        await expect(db.pool.query(add, [A, "email"])).rejects.toThrow();
      } finally {
        await db.pool.query("delete from chat_alert_failures where owner = $1", [A]);
      }
    });
  });

  describe("public content", () => {
    it("exposes only published blog posts to anon", async () => {
      await db.pool.query("insert into blog_posts (slug, title, excerpt, body, status, published_at) values ('pub', 't', 'e', 'b', 'published', now()), ('draft', 't', 'e', 'b', 'draft', null)");
      const slugs = await asActor(db, anon, async (c) => (await c.query("select slug from blog_posts")).rows.map((r) => r.slug));
      expect(slugs).toEqual(["pub"]);
      // Migration 191: how it was made and any correction are public; the pair can't come apart.
      await db.pool.query("update blog_posts set made_by = 'ai', correction = 'c', corrected_at = now() where slug = 'pub'");
      const label = await asActor(db, anon, async (c) => (await c.query("select made_by, correction from blog_posts")).rows);
      expect(label).toEqual([{ made_by: "ai", correction: "c" }]);
      await expect(db.pool.query("update blog_posts set corrected_at = null where slug = 'pub'")).rejects.toThrow(/correction_check/);
      await expect(db.pool.query("update blog_posts set made_by = 'someone' where slug = 'pub'")).rejects.toThrow(/made_by_check/);
      const w = await asActor(db, anon, (c) => attempt(c, "insert into blog_posts (slug, title, excerpt, body) values ('x', 't', 'e', 'b')"));
      expect(w.ok).toBe(false);
    });
  });

  describe("queue functions are not a bypass", () => {
    it("claim_scan_job called by a logged-in user cannot claim another owner's job", async () => {
      const claimed = await asActor(db, asA, async (c) => (await c.query("select * from claim_scan_job('rls-test')")).rows);
      expect(claimed.every((r) => r.owner === A)).toBe(true);
      const { rows } = await db.pool.query("select count(*)::int n from scan_jobs where owner = $1 and status <> 'pending'", [B]);
      expect(rows[0].n).toBe(0);
    });

    it("claim_scan_job called by anon claims nothing", async () => {
      const claimed = await asActor(db, anon, async (c) => (await c.query("select * from claim_scan_job('rls-test')")).rows);
      expect(claimed).toEqual([]);
      const { rows } = await db.pool.query("select count(*)::int n from scan_jobs where status <> 'pending'");
      expect(rows[0].n).toBe(0);
    });

    it("reset_stale_scan_jobs called by a client changes nothing", async () => {
      await db.pool.query("update scan_jobs set status = 'running', claimed_at = now() - interval '1 day' where owner = $1", [B]);
      try {
        await asActor(db, asA, (c) => c.query("select reset_stale_scan_jobs()"));
        await asActor(db, anon, (c) => c.query("select reset_stale_scan_jobs()"));
        const { rows } = await db.pool.query("select status from scan_jobs where owner = $1", [B]);
        expect(rows.every((r) => r.status === "running")).toBe(true);
      } finally {
        await db.pool.query("update scan_jobs set status = 'pending', claimed_at = null where owner = $1", [B]);
      }
    });
  });
});
