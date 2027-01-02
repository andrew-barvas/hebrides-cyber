// A copy of an account's data, for its owner (/privacy: data portability).
//
// Every table that holds an account's data is in EXPORTED_TABLES or, with a
// reason, in EXCLUDED_TABLES. accountExport.db.test.ts reads the real schema
// and fails when a new table is in neither, so this can't fall behind.
//
// Secrets never leave: a column named like one is dropped unless it is known
// to be harmless (SAFE_COLUMNS), and `omit` covers the ones whose name doesn't
// give them away, such as a Slack address that lets anyone post.
import type { SupabaseClient } from "@supabase/supabase-js";
import { isMissingSchemaError } from "./dbErrors";
import { chunk, PAGE_ROWS, type ReadError } from "./pagedRead";

export type ExportSpec = {
  /** The column holding the account's user id. Default "owner". */
  owner?: string;
  /** For a table with no owner of its own: the exported table it hangs from. */
  parent?: { table: string; column: string };
  /** What makes a row unique, so pages don't overlap. Default "id". */
  order?: readonly string[];
  omit?: readonly string[];
};

export const EXPORTED_TABLES: Record<string, ExportSpec> = {
  // The account
  users: { owner: "id", omit: ["is_admin"] },
  subscriptions: { omit: ["slack_webhook_url", "ms_teams_webhook_url", "granted_by", "grant_reason"] },
  trials: { order: ["owner"] },
  teams: { owner: "owner_id" },
  team_members: { parent: { table: "teams", column: "team_id" }, order: ["team_id", "user_id"] },
  team_invites: { parent: { table: "teams", column: "team_id" } },
  organizations: { owner: "owner_id" },
  org_members: { parent: { table: "organizations", column: "org_id" } },
  ip_allowlist: { parent: { table: "organizations", column: "org_id" } },
  sso_providers: { parent: { table: "organizations", column: "org_id" }, omit: ["certificate"] },
  notices: { owner: "person" },
  push_devices: { omit: ["endpoint", "p256dh", "auth"] },
  sign_in_checks: { owner: "user_id", order: ["session_id"] },
  usage_monthly: { order: ["owner", "month", "kind"] },
  deletion_requests: {},
  // What this person did. The rest of the entry can describe someone else.
  audit_logs: { owner: "actor", omit: ["owner", "target", "metadata", "resource_id", "entry_salt", "entry_hash", "redacted_at", "redacted_hash"] },

  // Sites and scans
  monitored_targets: {},
  clients: {},
  client_sites: {},
  verifications: { omit: ["token"] },
  scan_bundles: {},
  scans: { omit: ["proof_token"] },
  scan_results: { parent: { table: "scans", column: "scan_id" } },
  security_profiles: {},
  api_specs: {},
  custom_nuclei_templates: {},
  offensive_scan_authorizations: {},

  // Findings and the work on them
  finding_lifecycle: {},
  pulse_days: {},
  finding_triage: {},
  finding_comments: {},
  finding_files: {},
  finding_assignments: {},
  finding_work_status: {},
  fix_plans: {},
  fix_plan_items: { parent: { table: "fix_plans", column: "plan_id" }, order: ["plan_id", "check_id"] },
  ticket_links: {},
  sla_policies: { order: ["owner"] },
  saved_views: {},

  // Assets, kit and devices
  assets: {},
  asset_events: {},
  asset_inventory: {},
  account_tags: {},
  asset_tags: { order: ["asset_id", "tag_id"] },
  kit_items: {},
  agent_devices: {},
  agent_inventories: {},
  agent_device_days: { order: ["device_id", "day"] },
  dns_snapshots: { order: ["owner", "target_host"] },
  lookalike_domains: { order: ["target_domain", "candidate_domain"] },
  dmarc_reports: {},
  uptime_monitors: {},

  // Threats
  emerging_threat_alerts: {},
  threat_assets: {},
  threat_exposures: {},
  threat_exposure_events: {},
  threat_exposure_mitigations: {},
  threat_exposure_notes: {},
  threat_risk_acceptances: {},
  threat_checklist_progress: { order: ["exposure_id", "item_position"] },
  threat_alert_routes: { order: ["owner"] },
  threat_searches: { omit: ["seen"] },
  software_lists: {},
  software_flaw_statements: {},
  other_work: {},

  // Compliance paperwork
  ce_self_assessment: {},
  ce_profiles: {},
  questionnaires: {},
  questionnaire_answers: {},
  trust_documents: { omit: ["object_key"] },

  // Who we contact about Lookout
  lookout_contacts: {},

  // Connections, without what signs them in
  api_keys: {},
  webhooks: { omit: ["url"] },
  scheduled_reports: {},
  repo_connections: {},
  ticket_integrations: {},
  siem_integrations: { omit: ["auth_header", "endpoint"] },
  uptime_integrations: {},
  m365_tenants: {},
  workspace_connections: {},
};

const SECRET = "Only holds secrets, such as passwords and tokens.";
const WORKING = "Our own working record of queues, retries and what has been sent.";
const ON_REQUEST = "Prepared by our team, and can include unfinished work. Ask us for a copy.";
const STAFF = "About your staff rather than you. Ask us for a copy.";
const OUR_TEAM = "About the people who test for us. Who tested your systems is on your engagement page.";
const NO_ACCOUNT = "Holds the email addresses of people who asked for threat emails without an account. Every email has a link that deletes the address.";
const OURS = "Published by us. It holds nothing about your account.";

/** Shown in the file, so what's missing is never a surprise. */
export const EXCLUDED_TABLES: Record<string, string> = {
  agent_retired_tokens: SECRET,
  cloud_credentials: SECRET,
  target_auth_credentials: SECRET,
  dmarc_ingest_tokens: SECRET,
  engagement_secrets: SECRET,

  api_idempotency_keys: WORKING,
  scan_jobs: WORKING,
  version_reads: WORKING,
  report_shares: WORKING,
  exposure_rechecks: WORKING,
  asset_sources: WORKING,
  asset_sync_runs: WORKING,
  asset_list_checks: WORKING,
  chat_alert_failures: WORKING,
  certificate_reminders: WORKING,
  lookalike_domain_sweeps: WORKING,
  kev_alerts: WORKING,
  webhook_deliveries: WORKING,
  siem_waiting: WORKING,
  oncall_waiting: WORKING,
  chat_waiting: WORKING,
  email_waiting: WORKING,
  threat_alerts: WORKING,
  threat_follows: NO_ACCOUNT,
  threat_change_alerts: WORKING,
  threat_eval_jobs: WORKING,
  threat_owner_summaries: WORKING,
  threat_rechecks: WORKING,

  lookout_reports: ON_REQUEST,
  lookout_report_items: ON_REQUEST,
  lookout_report_versions: ON_REQUEST,
  engagements: ON_REQUEST,
  engagement_activity: ON_REQUEST,
  engagement_alerts: ON_REQUEST,
  engagement_checklist: ON_REQUEST,
  engagement_contacts: ON_REQUEST,
  engagement_coverage: ON_REQUEST,
  engagement_finding_work: ON_REQUEST,
  engagement_finding_returns: WORKING,
  engagement_reminders: WORKING,
  engagement_findings: ON_REQUEST,
  engagement_fix_dates: ON_REQUEST,
  engagement_letters: ON_REQUEST,
  engagement_messages: ON_REQUEST,
  engagement_quotes: ON_REQUEST,
  engagement_readiness: ON_REQUEST,
  engagement_report_items: ON_REQUEST,
  engagement_report_versions: ON_REQUEST,
  engagement_reports: ON_REQUEST,
  engagement_requests: ON_REQUEST,
  engagement_retest_items: ON_REQUEST,
  engagement_retests: ON_REQUEST,
  engagement_risk_decisions: ON_REQUEST,
  engagement_scope_hosts: ON_REQUEST,
  engagement_scope_requests: ON_REQUEST,
  engagement_scope_versions: ON_REQUEST,
  engagement_screenshots: ON_REQUEST,
  engagement_tester_access: ON_REQUEST,
  engagement_testers: ON_REQUEST,
  engagement_testing_windows: ON_REQUEST,
  exploit_chains: ON_REQUEST,
  exploit_simulations: ON_REQUEST,
  exploitability_assessments: ON_REQUEST,

  phishing_authorizations: STAFF,
  phishing_campaigns: STAFF,
  phishing_events: STAFF,
  phishing_recipients: STAFF,
  phishing_templates: STAFF,
  training_assignments: STAFF,
  training_rules: STAFF,
  trust_document_requests: "About the people who asked for your documents. Ask us for a copy.",

  trial_sites: "Which websites have had a free trial, as a scrambled code that isn't linked to any account.",
  blog_posts: OURS,
  finding_library: OURS,
  testers: OUR_TEAM,
  tester_qualifications: OUR_TEAM,
  threats: OURS,
  threat_changes: OURS,
  threat_cves: OURS,
  threat_guidance: OURS,
  threat_match_rules: OURS,
  threat_safe_checks: OURS,
  threat_sources: OURS,
  threat_versions: OURS,
};

const SECRET_NAME = /token|secret|passw|hash|sealed|encrypt|credential|cookie|(?:^|_)key$/;
/** Columns that only sound like secrets. */
const SAFE_COLUMNS = new Set(["asset_key", "question_key", "issue_key", "jira_project_key", "token_prefix"]);

/** A row without the columns that could sign someone in. */
export function withoutSecrets(table: string, row: Record<string, unknown>): Record<string, unknown> {
  const omit = EXPORTED_TABLES[table]?.omit ?? [];
  return Object.fromEntries(Object.entries(row).filter(([c]) => !omit.includes(c) && (SAFE_COLUMNS.has(c) || !SECRET_NAME.test(c))));
}

/** Full results are large: the latest finished scan of each site, up to this many sites. */
export const MAX_SCAN_RESULTS = 25;
/** Tables read at once. */
const AT_ONCE = 8;

type Row = Record<string, unknown>;
type Read = { ok: true; rows: Row[] } | { ok: false; error: ReadError };

export type AccountExport = {
  exportedAt: string;
  account: string;
  notes: string[];
  notIncluded: { table: string; why: string }[];
  data: Record<string, Row[]>;
};

async function readRows(db: SupabaseClient, table: string, column: string, values: string[]): Promise<Read> {
  const rows: Row[] = [];
  for (const part of chunk(values)) {
    for (let from = 0; ; ) {
      let query = db.from(table).select("*").in(column, part);
      for (const c of EXPORTED_TABLES[table].order ?? ["id"]) query = query.order(c, { ascending: true });
      const { data, error } = await query.range(from, from + PAGE_ROWS - 1);
      if (error) return isMissingSchemaError(error) ? { ok: true, rows: [] } : { ok: false, error: { ...error, message: `${table}: ${error.message}` } };
      const page = (data ?? []) as Row[];
      // Only an empty page is the end: the server may send fewer rows than asked.
      if (page.length === 0) break;
      for (const row of page) rows.push(row);
      from += page.length;
    }
  }
  return { ok: true, rows };
}

/** The latest finished scan of each site, newest first. */
function latestScanIds(scans: Row[]): string[] {
  const latest = new Map<string, Row>();
  for (const scan of scans.filter((s) => s.status === "completed")) {
    const seen = latest.get(String(scan.target_url));
    if (!seen || String(scan.created_at) > String(seen.created_at)) latest.set(String(scan.target_url), scan);
  }
  return [...latest.values()]
    .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)))
    .slice(0, MAX_SCAN_RESULTS)
    .map((s) => String(s.id));
}

/**
 * Everything the account holds, or an error: never part of it as if it were
 * the whole. A table whose migration isn't applied yet comes back empty.
 */
export async function buildAccountExport(db: SupabaseClient, ownerId: string, now: Date = new Date()): Promise<{ ok: true; export: AccountExport } | { ok: false; error: ReadError }> {
  const found = new Map<string, Row[]>();
  const tables = Object.keys(EXPORTED_TABLES);
  // Parents first: a child table is found by its parents' ids.
  for (const group of [tables.filter((t) => !EXPORTED_TABLES[t].parent), tables.filter((t) => EXPORTED_TABLES[t].parent)]) {
    for (const part of chunk(group, AT_ONCE)) {
      const reads = await Promise.all(
        part.map(async (table) => {
          const { owner = "owner", parent } = EXPORTED_TABLES[table];
          if (!parent) return [table, await readRows(db, table, owner, [ownerId])] as const;
          const parents = found.get(parent.table) ?? [];
          const ids = table === "scan_results" ? latestScanIds(parents) : parents.map((r) => String(r.id));
          return [table, await readRows(db, table, parent.column, ids)] as const;
        }),
      );
      for (const [table, read] of reads) {
        if (!read.ok) return read;
        found.set(table, read.rows);
      }
    }
  }

  return {
    ok: true,
    export: {
      exportedAt: now.toISOString(),
      account: ownerId,
      notes: [
        "Passwords, tokens, keys and webhook addresses are left out, so this file can't be used to sign in anywhere.",
        `scan_results has the latest finished scan of each site, for up to ${MAX_SCAN_RESULTS} sites. finding_lifecycle has every finding we have tracked, with its dates.`,
        "Messages sent through our contact form aren't linked to an account. Ask us for those, or for anything under notIncluded: admin@hebridescyber.co.uk",
      ],
      notIncluded: Object.entries(EXCLUDED_TABLES).filter(([, why]) => why !== OURS).map(([table, why]) => ({ table, why })),
      data: Object.fromEntries(tables.map((t) => [t, (found.get(t) ?? []).map((row) => withoutSecrets(t, row))])),
    },
  };
}
