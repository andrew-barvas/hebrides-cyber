// Every audit action, and what the account it belongs to is shown of it
// (docs/API.md, "Activity log"). The activity log and the export read this, so
// an action that isn't here is never shown: auditCatalogue.test.ts fails on one
// that is written but not listed.
//
// `details` are the only parts of `metadata` that go out. Leave out free text
// about a person, error text, and anything a member who isn't the owner
// shouldn't read. Addresses are cut to their host (auditExport.ts), because a
// chat webhook's address is itself the key to it.

import { ACTIVITY_AREAS, type ActivityArea } from "./activityAreas";

export type ShownAction = {
  area: ActivityArea;
  label: string;
  /** Which metadata goes out. "all" is for Threat Watch, whose export has always carried the lot. */
  details: readonly string[] | "all";
  /**
   * Set when the recorded actor isn't who did it: a visitor with a link, or our
   * own scan worker, both of which were recorded under the account's owner.
   */
  by?: "link" | "system";
};
export type CatalogueEntry = ShownAction | { hidden: string };

const show = (area: ActivityArea, label: string, details: ShownAction["details"] = [], by?: ShownAction["by"]): ShownAction => ({ area, label, details, ...(by ? { by } : {}) });
const hide = (why: string): CatalogueEntry => ({ hidden: why });

const NOT_AN_ACCOUNT = "about the service, not one customer's account";
const STAFF_DRAFT = "our own work before the customer is shown it";
const SURPRISE = "the test only works if staff on the account can't see it coming";
const JOB_NOISE = "a step of our own nightly job";

/** No longer recorded, but still listed so an account's older entries keep showing. */
export const RETIRED_ACTIONS: readonly string[] = [
  "team_member.invited", // people with an account were added without accepting an invitation
];

export const AUDIT_CATALOGUE: Record<string, CatalogueEntry> = {
  // Account and sign-in
  "account.terms_accepted": show("account", "Terms accepted", ["version", "where"]),
  "account.data_exported": show("account", "Account data downloaded"),
  "account.deletion_requested": show("account", "Account deletion requested"),
  "two_factor.enabled": show("account", "Two-factor sign-in turned on", ["authenticators"]),
  "two_factor.removed": show("account", "Authenticator app removed", ["authenticators"]),
  "session.ended": show("account", "Signed out other devices", ["count"]),
  "push.enabled": show("account", "Alerts switched on for a device", ["device"]),
  "push.disabled": show("account", "Alerts switched off for a device", []),
  "audit_log.exported": show("account", "Activity log downloaded", ["prefix", "area", "format", "from", "to", "rows", "truncated"]),
  "stripe.checkout.completed": show("account", "Plan bought", ["plan", "period"]),
  "stripe.subscription.updated": show("account", "Subscription changed", ["plan", "status"]),
  "stripe.subscription.deleted": show("account", "Subscription ended"),
  "stripe.payment_failed": show("account", "Payment failed"),
  "trial.started": show("account", "Free trial started", ["domain", "ends_on"]),
  "admin.subscription_overridden": show("account", "Plan changed by Hebrides Cyber", ["plan", "status"]),

  // Team
  "team.invite_created": show("team", "Invitation created", ["email", "role"]),
  "team.invite_cancelled": show("team", "Invitation cancelled"),
  "team.invite_accepted": show("team", "Invitation accepted", ["role"]),
  "team.invite_declined": show("team", "Invitation declined", ["role"]),
  "team.two_step_required": show("team", "Two-factor sign-in required for the team", ["from"]),
  "team.two_step_not_required": show("team", "Two-factor sign-in no longer required for the team"),
  "team_member.invited": show("team", "Person added to the team", ["invited_email", "role"]),
  "team_member.role_changed": show("team", "Team role changed", ["email", "from", "new_role"]),
  "team_member.removed": show("team", "Person removed from the team", ["email"]),
  "team_member.left": show("team", "Person left the team"),

  // Keys and connections
  "api_key.created": show("keys", "API key created", ["name", "key_prefix", "scopes"]),
  "api_key.scopes_changed": show("keys", "API key permissions changed", ["from", "to"]),
  "api_key.allowlist_updated": show("keys", "API key allowed addresses changed", ["allowed_cidrs"]),
  "api_key.revoked": show("keys", "API key revoked"),
  "webhook.created": show("keys", "Webhook added", ["url", "name", "events"]),
  "webhook.events_changed": show("keys", "Webhook events changed", ["events"]),
  "webhook.removed": show("keys", "Webhook removed"),
  "webhook_delivery.redelivered": show("keys", "Webhook delivery sent again"),
  "webhook_delivery.dead": show("keys", "Webhook delivery given up", [], "system"),
  "siem_integration.created": show("keys", "SIEM connection added", ["type", "endpoint"]),
  "siem_integration.deleted": show("keys", "SIEM connection removed"),
  "uptime.connected": show("keys", "Uptime monitoring connected", ["provider"]),
  "uptime.disconnected": show("keys", "Uptime monitoring disconnected", ["provider"]),
  "uptime.monitor_created": show("keys", "Uptime monitors created", ["provider", "count"]),
  "m365_tenant.consent_started": show("keys", "Microsoft 365 connection started"),
  "m365_tenant.consent_declined": show("keys", "Microsoft 365 permission declined"),
  "m365_tenant.consent_failed": show("keys", "Microsoft 365 connection failed", ["missing"]),
  "m365_tenant.connection_refused": show("keys", "Microsoft 365 connection refused"),
  "m365_tenant.connected": show("keys", "Microsoft 365 connected"),
  "m365_tenant.disconnected": show("keys", "Microsoft 365 disconnected"),
  "workspace_connection.consent_started": show("keys", "Google Workspace connection started"),
  "workspace_connection.consent_declined": show("keys", "Google Workspace permission declined"),
  "workspace_connection.consent_failed": show("keys", "Google Workspace connection failed", ["missing"]),
  "workspace_connection.connected": show("keys", "Google Workspace connected"),
  "workspace_connection.disconnected": show("keys", "Google Workspace disconnected"),

  // Sites and scans
  "monitored_target.added": show("sites", "Site added", ["domain", "via"]),
  "monitored_target.paused": show("sites", "Site paused, over the plan's limit", ["domain"]),
  "monitored_target.resumed": show("sites", "Paused site started again", ["domain"]),
  "domain_verification.succeeded": show("sites", "Site ownership proved", ["method"]),
  "domain_verification.failed": show("sites", "Site ownership check failed", ["method"]),
  "domain_verification.renewed": show("sites", "Site ownership proof renewed", [], "system"),
  "domain_verification.lapsed": show("sites", "Site ownership proof ran out", [], "system"),
  "scan_window.updated": show("sites", "Scan times changed", ["start", "end", "tz"]),
  "client.created": show("sites", "Client added", ["name"]),
  "client.updated": show("sites", "Client changed", ["name", "archived", "sites"]),
  "client.sites_chosen": show("sites", "Client's sites chosen", ["client", "sites"]),
  "client.logo_changed": show("sites", "Client's logo changed", ["name"]),
  "client.logo_removed": show("sites", "Client's logo removed", ["name"]),
  "client.deleted": show("sites", "Client deleted", ["name"]),
  "client.report_scheduled": show("sites", "Client's report scheduled", ["frequency", "recipients"]),
  "client.report_stopped": show("sites", "Client's scheduled report stopped"),
  "scan_frequency.updated": show("sites", "How often a site is scanned changed", ["every_days"]),
  "scan.started": show("sites", "Scan started running", ["target_url", "scan_profile"], "system"),
  "scan.completed": show("sites", "Scan finished", ["target_url", "score"], "system"),
  "scan.failed": show("sites", "Scan failed", ["target_url"], "system"),
  "scan.cancelled": show("sites", "Scan cancelled", ["state"]),
  "scan.rechecked": show("sites", "Part of a scan checked again", ["target_url", "tools", "outcome"], "system"),
  "lookout_scan.profile_lowered": show("sites", "Scan run with fewer checks than asked", ["target_url", "requested", "ran"], "system"),
  "login_recorder.succeeded": show("sites", "Sign-in recorded for scanning", ["loginUrl"]),
  "login_recorder.failed": show("sites", "Sign-in recording failed", ["loginUrl"]),
  "custom_check.created": show("sites", "Custom check added", ["template_id", "severity"]),
  "custom_check.deleted": show("sites", "Custom check deleted"),
  "site_alert.sent": show("sites", "Site alert sent", ["kind", "title", "channels"], "system"),
  "site_alert.failed": show("sites", "Site alert not delivered", ["kind", "title", "channels"], "system"),
  "discovered_host.accepted": show("sites", "Discovered addresses accepted", ["hosts"]),
  "discovered_host.rejected": show("sites", "Discovered addresses rejected", ["hosts"]),
  "discovered_host.third_party": show("sites", "Discovered addresses marked as someone else's", ["hosts"]),

  // Findings and fixes
  "finding.triaged": show("findings", "Finding decision saved", ["via", "count", "items"]),
  "finding.untriaged": show("findings", "Finding decision removed", ["via", "count", "items"]),
  "finding.status_changed": show("findings", "Finding status changed", ["via", "host", "check_id", "from", "to", "reason", "expires_at"]),
  "finding.assigned": show("findings", "Finding assigned", ["via", "count", "assignee_email", "items"]),
  "finding.unassigned": show("findings", "Finding unassigned", ["via", "count", "items"]),
  "finding.reopened": show("findings", "Fixed finding found again", ["count", "items"], "system"),
  "finding.comment_added": show("findings", "Comment added to a finding", ["via", "host", "check_id"]),
  "finding.comment_deleted": show("findings", "Comment deleted from a finding", ["via", "host", "check_id"]),
  "sla_policy.updated": show("findings", "Fix deadlines changed", ["days", "warn_days", "alerts_enabled"]),
  // A view's name is its owner's until they share it, so it stays out.
  "finding_view.created": show("findings", "Saved view created", ["shared"]),
  "finding_view.updated": show("findings", "Saved view changed", ["shared"]),
  "finding_view.deleted": show("findings", "Saved view deleted", ["shared"]),
  "fix_plan.created": show("findings", "Fix plan created", ["host", "items"]),
  "fix_plan.revoked": show("findings", "Fix plan link cancelled"),
  "fix_plan.item_marked_done": show("findings", "Fix marked done from the plan link", ["checkId"], "link"),
  "fix_plan.item_reopened": show("findings", "Fix marked not done from the plan link", ["checkId"], "link"),
  "exploitability_assessment.viewed": show("findings", "Exploitability read with an API key", ["count"]),

  // Assets and kit
  "asset.context_changed": show("assets", "Asset details changed", ["field", "from", "to"]),
  "asset.responsible_changed": show("assets", "Person responsible for an asset changed"),
  "asset.ownership_changed": show("assets", "Whose an asset is changed", ["from", "to"]),
  "asset.retired": show("assets", "Asset retired"),
  "asset.reactivated": show("assets", "Asset brought back"),
  "asset.tagged": show("assets", "Tag added to an asset", ["tag"]),
  "asset.untagged": show("assets", "Tag removed from an asset", ["tag"]),
  "asset.exported": show("assets", "Asset register downloaded", ["count", "filters"]),
  "asset_tag.created": show("assets", "Asset tag created", ["name"]),
  "asset_tag.deleted": show("assets", "Asset tag deleted", ["name"]),
  "agent_device.created": show("assets", "Device added", ["name"]),
  "agent_device.revoked": show("assets", "Device removed"),
  "agent_device.token_reused": show("assets", "A device's old key was used again, so the device was stopped", ["name"], "system"),
  "lookalike_domain.updated": show("assets", "Lookalike domain case changed", ["domain", "from", "to", "reported_to"]),
  "kit_item.created": show("assets", "Office kit added"),
  "kit_item.updated": show("assets", "Office kit changed", ["fields"]),
  "kit_item.deleted": show("assets", "Office kit deleted"),
  "kit_item.mapped": hide("our own matching of kit names to the catalogue"),
  "kit_alert.resolved": show("assets", "Kit alert marked patched", ["patched_on"]),
  "kit_alert.reopened": show("assets", "Kit alert reopened"),

  // Threat Watch
  "threat_alert.sent": show("threats", "Threat alert sent", "all"),
  "threat_alert.failed": show("threats", "Threat alert not delivered", "all"),
  "threat_alert.escalated": show("threats", "Threat alert escalated", "all"),
  "threat_change_alert.sent": show("threats", "Threat update sent", "all"),
  "threat_change_alert.failed": show("threats", "Threat update not delivered", "all"),
  "threat_alert_route.updated": show("threats", "Threat alert settings changed", "all"),
  "threat_checklist.item_completed": show("threats", "Fix step ticked", "all"),
  "threat_checklist.item_reopened": show("threats", "Fix step unticked", "all"),
  "threat_exposure.assigned": show("threats", "Exposure assigned", "all"),
  "threat_exposure.bulk_action": show("threats", "Several exposures changed at once", "all"),
  "threat_exposure.status_changed": show("threats", "Exposure status changed", "all"),
  "threat_exposure.recheck_requested": show("threats", "Exposure re-check asked for", "all"),
  "threat_exposure.rechecked": show("threats", "Exposure checked again", "all"),
  "threat_exposure.verified": show("threats", "Exposure fix confirmed", "all"),
  "threat_exposure.mitigation_recorded": show("threats", "Workaround recorded", "all"),
  "threat_exposure.mitigation_removed": show("threats", "Workaround removed", "all"),
  "threat_portfolio.exported": show("threats", "Portfolio downloaded", "all"),
  "threat_portfolio.scheduled": show("threats", "Portfolio report schedule changed", "all"),
  "threat_portfolio.sent": show("threats", "Portfolio report sent", "all"),
  "threat_report.run": show("threats", "Threat report made", "all"),
  "threat_report.scheduled": show("threats", "Threat report schedule changed", "all"),
  "threat_report.sent": show("threats", "Threat report sent", "all"),
  "threat_risk.requested": show("threats", "Risk acceptance asked for", "all"),
  "threat_risk.approved": show("threats", "Risk accepted", "all"),
  "threat_risk.rejected": show("threats", "Risk acceptance refused", "all"),
  "threat_risk.expired": show("threats", "Risk acceptance ran out", "all"),
  "threat_risk.not_affected_requested": show("threats", "Not affected: approval asked for", "all"),
  "threat_risk.not_affected_approved": show("threats", "Not affected: approved", "all"),
  "threat_risk.not_affected_rejected": show("threats", "Not affected: refused", "all"),
  "threat_risk.not_affected_reopened": show("threats", "Not affected: reopened", "all"),
  "threat_ticket.created": show("threats", "Ticket created for an exposure", "all"),
  "threat_ticket.closed": show("threats", "Exposure ticket closed", "all"),
  "threat_ticket.resolved": show("threats", "Exposure ticket resolved", "all"),
  "software_list.created": show("threats", "Software parts list added", ["name", "parts"]),
  "software_list.replaced": show("threats", "Software parts list replaced", ["name", "parts"]),
  "software_list.deleted": show("threats", "Software parts list deleted", ["name"]),
  "threat_search.saved": show("threats", "Search saved for email updates"),
  "threat_search.removed": show("threats", "Saved search removed"),
  "threat_view.created": show("threats", "Saved view created", "all"),
  "threat_view.updated": show("threats", "Saved view changed", "all"),
  "threat_view.deleted": show("threats", "Saved view deleted", "all"),
  "threat.drafted": hide(NOT_AN_ACCOUNT),
  "threat.published": hide(NOT_AN_ACCOUNT),
  "threat.updated": hide(NOT_AN_ACCOUNT),
  "threat.retired": hide(NOT_AN_ACCOUNT),

  // Testing
  "engagement_request.sent": show("testing", "Test asked for", ["systems"]),
  "engagement_request.cancelled": show("testing", "Test request cancelled"),
  "engagement_request.declined": show("testing", "Test request answered"),
  "engagement_request.booked": show("testing", "Test booked"),
  "engagement.created": show("testing", "Test set up", ["reference"]),
  "engagement.updated": show("testing", "Test details changed", ["fields"]),
  "engagement.state_changed": show("testing", "Test moved to its next stage", ["from", "to"]),
  "engagement.contacts_updated": show("testing", "Test contacts changed"),
  "engagement.windows_updated": show("testing", "Testing times changed", ["count"]),
  "engagement.aborted": show("testing", "Testing stopped", ["from", "authorisations_revoked"]),
  "engagement_scope.host_added": show("testing", "Address added to the test's scope", ["host", "included"]),
  "engagement_scope.host_removed": show("testing", "Address removed from the test's scope", ["host"]),
  "engagement_scope.taken_out": show("testing", "System taken out of the test", ["host", "reason"]),
  "engagement_scope.refused": show("testing", "Address refused: outside what may be tested", ["host"]),
  "engagement_fix_date.proposed": show("testing", "Fix date offered", ["findings", "due_on", "from_team"]),
  "engagement_fix_date.agreed": show("testing", "Fix date agreed", ["findings", "from_team"]),
  "engagement_readiness.answered": show("testing", "Getting ready for a test: answer changed", ["item", "status"]),
  "engagement_risk.accepted": show("testing", "Risk accepted for a test finding", ["severity", "review_on"]),
  "engagement_risk.ended": show("testing", "Accepted risk ended for a test finding"),
  "engagement_tester.assigned": show("testing", "Tester added to your test"),
  "engagement_tester.removed": show("testing", "Tester taken off your test"),
  "engagement_finding.exported": show("testing", "Test findings downloaded", ["findings"]),
  "tester.added": hide(NOT_AN_ACCOUNT),
  "tester.active_set": hide(NOT_AN_ACCOUNT),
  "tester_qualification.added": hide(NOT_AN_ACCOUNT),
  "tester_qualification.removed": hide(NOT_AN_ACCOUNT),
  "engagement_letter.issued": show("testing", "Test letter issued", ["systems_shown", "findings_shown"]),
  "engagement_letter.withdrawn": show("testing", "Test letter withdrawn"),
  "engagement_message.sent": show("testing", "Test message sent", ["from_team"]),
  "engagement_alert.chat_set": show("testing", "Test alerts in chat turned on or off", ["on"]),
  "engagement_activity.shared": show("testing", "Testing activity shared with you", ["count"]),
  "engagement_activity.answered": show("testing", "Testing activity answered", ["response"]),
  "engagement_activity.created": hide(STAFF_DRAFT),
  "engagement_activity.imported": hide(STAFF_DRAFT),
  "engagement_activity.deleted": hide(STAFF_DRAFT),
  "engagement_checklist.updated": hide(STAFF_DRAFT),
  "engagement_coverage.updated": hide(STAFF_DRAFT),
  "engagement_coverage.lists_changed": hide(STAFF_DRAFT),
  "engagement_finding.created": hide(STAFF_DRAFT),
  "engagement_finding.imported": hide(STAFF_DRAFT),
  "finding_library.saved": hide(STAFF_DRAFT),
  "finding_library.deleted": hide(STAFF_DRAFT),
  "engagement_finding.confirmed": show("testing", "Test finding confirmed", ["severity"]),
  "engagement_finding.withdrawn": show("testing", "Test finding withdrawn", ["severity"]),
  "engagement_finding.updated": show("testing", "Test finding updated", ["status", "due_on"]),
  "engagement_finding.ticket_created": show("testing", "Ticket created for a test finding", ["issue_key", "provider"]),
  "engagement_tester_access.given": show("testing", "Tester given access to your test"),
  "engagement_tester_access.changed": show("testing", "Tester's access to your test changed"),
  "engagement_tester_access.ended": show("testing", "Tester's access to your test ended"),
  "engagement_screenshot.added": show("testing", "Screenshot added to a test finding"),
  "engagement_screenshot.removed": show("testing", "Screenshot removed from a test finding"),
  "engagement_secret.added": show("testing", "Test password stored", ["kind"]),
  "engagement_secret.opened": show("testing", "Test password opened"),
  "engagement_secret.erased": show("testing", "Test password erased"),
  "engagement_secret.erased_at_end": show("testing", "Test passwords erased as testing ended", ["erased"]),
  "engagement_evidence.retention_set": show("testing", "Test evidence keep time changed", ["days"]),
  "engagement_evidence.deleted": show("testing", "Test evidence deleted on its date", ["records"]),
  "engagement_evidence.viewed": hide("recorded without the account it is about"),
  "engagement_report.created": hide(STAFF_DRAFT),
  "engagement_report.redrafted": hide(STAFF_DRAFT),
  "engagement_report.edited": hide(STAFF_DRAFT),
  "engagement_report.published": show("testing", "Test report published"),
  "engagement_report.unpublished": show("testing", "Test report taken back"),
  "engagement_report.acknowledged": show("testing", "Test report acknowledged"),
  "engagement_retest.requested": show("testing", "Retest asked for", ["findings", "authorised_until"]),
  "engagement_retest.cancelled": show("testing", "Retest cancelled"),
  "engagement_retest.declined": show("testing", "Retest declined"),
  "engagement_retest.recorded": show("testing", "Retest results recorded", ["findings", "fixed"]),
  "engagement_retest.corrected": show("testing", "Retest results corrected", ["findings", "fixed"]),
  "engagement_retest.terms_set": show("testing", "Retest terms set", ["retests_included", "retest_days"]),
  "exploit_simulation.planned": hide(STAFF_DRAFT),
  "exploit_simulation.status_changed": hide(STAFF_DRAFT),
  "exploit_chain.computed": show("testing", "Attack paths worked out", ["chain_count", "truncated"]),
  "offensive_scan.authorized": show("testing", "Active testing authorised", ["scope", "expires_at"]),
  "offensive_scan.revoked": show("testing", "Active testing authorisation withdrawn"),
  "offensive_scan.ran": show("testing", "Active testing scan ran", ["target_url", "profile"], "system"),
  "offensive_scan.refused": show("testing", "Active testing scan refused", ["target_url", "reason"], "system"),
  "active_scan.refused": show("testing", "Scan ran without the checks that send test input", ["target_url", "reason"], "system"),
  "offensive_scan.halted": show("testing", "Active testing scan stopped", ["target_url", "reason"], "system"),

  // Reports and sharing
  "share_link.created": show("reports", "Report link created", ["expires_at"]),
  "share_link.revoked": show("reports", "Report link cancelled"),
  "share_link.viewed": show("reports", "Report opened with its link", [], "link"),
  "lookout_report.created": hide(STAFF_DRAFT),
  "lookout_report.edited": hide(STAFF_DRAFT),
  "lookout_report.published": show("reports", "Lookout report published"),
  "lookout_report.unpublished": show("reports", "Lookout report taken back"),
  "lookout_report.acknowledged": show("reports", "Lookout report acknowledged"),
  "questionnaire.created": show("reports", "Questionnaire uploaded", ["format", "questions"]),
  "questionnaire.deleted": show("reports", "Questionnaire deleted"),
  "ce_assessment.saved": show("reports", "Cyber Essentials answers saved", ["answered"]),
  "security_profile.published": show("reports", "Security profile published", ["host"]),
  "security_profile.removed": show("reports", "Security profile removed", ["host"]),
  "trust_document.uploaded": show("reports", "Document uploaded", ["host", "kind", "visibility"]),
  "trust_document.updated": show("reports", "Document details changed", ["title", "kind", "visibility"]),
  "trust_document.deleted": show("reports", "Document deleted"),
  "trust_document.downloaded": show("reports", "Document downloaded with an approved link", [], "link"),
  "trust_document_request.received": show("reports", "Someone asked for a document", [], "link"),
  "trust_document_request.approved": show("reports", "Document request approved"),
  "trust_document_request.declined": show("reports", "Document request declined"),

  // Training. Phishing tests stay out: a member could be one of the people tested.
  "training_rule.created": show("training", "Training rule created", ["trigger", "required"]),
  "training_rule.updated": show("training", "Training rule changed", ["trigger", "required", "enabled"]),
  "training_rule.deleted": show("training", "Training rule deleted"),
  "training_assignment.waived": show("training", "Training waived for someone"),
  "training_assignment.exported": show("training", "Training records downloaded", ["format", "rows"]),
  "training_assignment.completed": show("training", "Training completed", [], "link"),
  "training_assignment.assigned": hide(JOB_NOISE),
  "training_assignment.reminded": hide(JOB_NOISE),
  "training_assignment.escalated": hide(JOB_NOISE),
  "phishing_authorization.recorded": hide(SURPRISE),
  "phishing_authorization.revoked": hide(SURPRISE),
  "phishing_campaign.created": hide(SURPRISE),
  "phishing_campaign.scheduled": hide(SURPRISE),
  "phishing_campaign.paused": hide(SURPRISE),
  "phishing_campaign.resumed": hide(SURPRISE),
  "phishing_campaign.cancelled": hide(SURPRISE),
  "phishing_event.reported": hide(SURPRISE),
  "phishing_template.created": hide(SURPRISE),
  "phishing_template.updated": hide(SURPRISE),
  "phishing_template.approved": hide(SURPRISE),
  "phishing_template.retired": hide(SURPRISE),
  "phishing_template.test_sent": hide(SURPRISE),

  // Our own operations
  "admin.customer_viewed": hide("our own support work"),
  "admin.scan_cancelled": hide("our own support work"),
  "admin.scan_retried": hide("our own support work"),
  "admin.stale_jobs_recovered": hide(NOT_AN_ACCOUNT),
  "admin.sentry_test_sent": hide(NOT_AN_ACCOUNT),
  "admin.tool_disabled": hide(NOT_AN_ACCOUNT),
  "admin.tool_enabled": hide(NOT_AN_ACCOUNT),
};

/** What the account is shown of an action, or null: hidden, or not one we know. */
export function shownAction(action: string): ShownAction | null {
  const entry = Object.hasOwn(AUDIT_CATALOGUE, action) ? AUDIT_CATALOGUE[action] : undefined;
  return entry && "area" in entry ? entry : null;
}

export const isActivityArea = (v: string): v is ActivityArea => Object.hasOwn(ACTIVITY_AREAS, v);

export const actionsIn = (area: ActivityArea): string[] => Object.keys(AUDIT_CATALOGUE).filter((a) => shownAction(a)?.area === area);
