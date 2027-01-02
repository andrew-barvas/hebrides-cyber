import { execFileSync } from "node:child_process";
import { describe, expect, it } from "vitest";
import { ALERT_KINDS } from "./alertKinds";
import { MESSAGE_GROUPS } from "./customerMessages";
import { NOT_NOTICES, NOTICE_AREAS, NOTICE_KINDS, noticeLabel } from "./noticeKinds";

// Every file that sends email, and the messages on /dashboard/alerts it
// accounts for. A new sender fails here until it is listed: add the message to
// customerMessages.ts, or say why a customer doesn't need it there.
const SENDERS: Record<string, readonly string[] | { why: string }> = {
  "src/lib/attackSurfaceMonitor.ts": [...ALERT_KINDS],
  "src/lib/accessReview.ts": ["access-review"],
  "src/lib/apiKeyReminders.ts": ["api-key-ending"],
  "src/lib/ceRenewalReminders.ts": ["ce-renewal"],
  "src/lib/signInChecks.ts": ["new-sign-in"],
  "src/lib/chatAlertHealth.ts": ["chat-broken"],
  "src/lib/deviceAgent/tokenReuse.ts": ["old-device-token"],
  "src/lib/emergingThreatAlerts.ts": ["emerging-threat"],
  "src/lib/engagementAlerts.ts": ["engagement"],
  "src/lib/engagementReminders.ts": ["engagement"],
  "src/lib/kitWatch/job.ts": ["kit-watch"],
  "src/lib/lookoutReportNotice.ts": ["lookout-report"],
  "src/lib/monthlyDigest.ts": ["monthly-digest"],
  "src/lib/paymentGrace.ts": ["billing"],
  "src/lib/planEnd.ts": ["billing"],
  "src/lib/repoLinkReminder.ts": ["repository"],
  "src/lib/scanAlerts.ts": ["urgent-finding"],
  "src/lib/scanCompletionEmail.ts": ["scan-finished"],
  "src/lib/scanFailureEmail.ts": ["scan-failed"],
  "src/lib/oncallWaiting.ts": ["on-call-failing"],
  "src/lib/siemWaiting.ts": ["siem-failing"],
  "src/lib/siteLimits.ts": ["billing"],
  "src/lib/slaAlerts.ts": ["fix-deadline"],
  "src/lib/testFindingReturns.ts": ["test-finding-back"],
  "src/lib/threatWatch/alerts.ts": ["threat-exposure", "threat-deadline", "threat-change"],

  "src/lib/threatWatch/threatSearches.ts": ["threat-search"],
  "src/lib/threatWatch/assignedNotice.ts": ["assigned"],
  "src/lib/threatWatch/threatFollows.ts": { why: "to whoever asked on the public threats page, who may have no account. Each has its own link to stop it" },
  "src/lib/trial.ts": ["billing"],
  "src/lib/uptimeAlerts.ts": ["site-down"],
  "src/lib/webhookHealth.ts": ["webhook-off"],
  "src/lib/weeklyFixEmail.ts": ["weekly-fix"],
  "src/lib/fixDateReminders.ts": ["engagement"],
  "src/lib/engagementTickets.ts": ["engagement"],
  "src/pages/api/admin/engagement-leftovers.ts": ["engagement"],
  "src/pages/api/admin/engagement-requests.ts": ["engagement"],
  "src/pages/api/admin/engagement-retests.ts": ["engagement"],
  "src/pages/api/engagements/[id]/fix-dates.ts": ["engagement"],
  "src/pages/api/engagements/[id]/readiness.ts": { why: "to us" },
  "src/pages/api/engagements/[id]/risks.ts": { why: "to us" },
  "src/pages/api/engagements/[id]/leftovers.ts": { why: "to us" },
  "src/pages/api/engagements/[id]/messages.ts": ["engagement"],
  "src/pages/api/engagements/[id]/scope-requests.ts": ["engagement"],
  "src/pages/api/engagements/[id]/speed-limit.ts": ["engagement"],
  "src/pages/api/engagements/[id]/take-out.ts": ["engagement"],
  "src/pages/api/findings/assign.ts": ["assigned"],
  "src/pages/api/plans/[token]/done.ts": ["plan-item-done"],
  "src/pages/api/profile/[slug]/documents/[id]/request.ts": ["document-request"],
  "src/pages/api/stripe/webhook.ts": ["billing"],
  "src/pages/api/team.ts": ["two-factor"],
  "src/pages/api/trust-documents/requests/[id].ts": ["document-request"],
  "src/pages/api/work/other.ts": ["assigned"],
  "src/pages/api/work/test-finding.ts": ["test-finding-assigned"],
  "src/scripts/reverify-domains.ts": ["ownership"],
  "src/scripts/send-scheduled-reports.ts": ["scheduled-report"],
  "src/lib/engagementNotify.ts": { why: "helper: its callers are listed" },
  "src/lib/plainEmail.ts": { why: "helper: its callers are listed" },
  "src/lib/phishing/events.ts": { why: "to the customer's staff, in a phishing exercise the customer runs" },
  "src/lib/phishing/job.ts": { why: "to the customer's staff, in a phishing exercise the customer runs" },
  "src/lib/phishing/templateStore.ts": { why: "a preview the person has just asked for" },
  "src/lib/phishing/trainingStore.ts": { why: "to the customer's staff, for training the customer sets" },
  "src/lib/blogPublishGuard.ts": { why: "to us" },
  "src/pages/api/account/request-audit.ts": { why: "to us" },
  "src/pages/api/account/request-deletion.ts": { why: "to us" },
  "src/pages/api/account/support.ts": { why: "to us" },
  "src/pages/api/contact.ts": { why: "to us" },
  "src/pages/api/engagement-requests.ts": { why: "to us" },
  "src/pages/api/engagements/[id]/abort.ts": { why: "to us" },
  "src/pages/api/engagements/[id]/pause.ts": { why: "to us and the testers; the customer's comes from engagementAlerts.ts" },
  "src/pages/api/engagements/[id]/retests.ts": { why: "to us" },
  "src/scripts/check-deletion-requests.ts": { why: "to us" },
  "src/scripts/db-size-guard.ts": { why: "to us" },
  "src/scripts/remind-lookout-reports.ts": { why: "to us" },
  "src/scripts/remind-threat-drafts.ts": { why: "to us" },
  "src/scripts/send-weekly-funnel.ts": { why: "to us" },
  "src/scripts/threat-watch-staleness.ts": { why: "to us" },
};

/** Sent some other way: chat, on-call, or by Supabase's sign-in service. */
const NOT_OUR_EMAIL = ["scan-chat", "on-call", "sign-in"];

const messages = MESSAGE_GROUPS.flatMap((g) => g.messages);

describe("the list of everything we send", () => {
  it("accounts for every file that sends email, and no others", () => {
    const found = execFileSync("git", ["grep", "-lE", "import .*\\b(sendEmail|sendPlainEmail|notifyOwner|notifyCustomer|notifyTeam)\\b.* from", "--", "src"], { encoding: "utf8" })
      .split("\n")
      .filter((f) => f && !f.includes(".test."));
    expect(found.sort()).toEqual(Object.keys(SENDERS).sort());
  });

  it("lists each message once, and each is really sent", () => {
    const ids = messages.map((m) => m.id);
    expect(new Set(ids).size).toBe(ids.length);
    const sent = Object.values(SENDERS).flatMap((s) => ("why" in s ? [] : s));
    expect([...ids].sort()).toEqual([...new Set([...sent, ...NOT_OUR_EMAIL])].sort());
  });

  it("puts each message in the notices list, or says why not", () => {
    expect([...NOTICE_KINDS, ...Object.keys(NOT_NOTICES)].sort()).toEqual(messages.map((m) => m.id).sort());
    expect(NOTICE_AREAS.flatMap((a) => a.kinds).sort()).toEqual([...NOTICE_KINDS].sort());
    expect(noticeLabel("site-down")).toEqual({ label: "Site down or back up", area: "Changes to your sites and devices" });
    expect(noticeLabel("retired-kind")).toBeNull();
  });

  it("records a notice wherever one of those messages is sent", () => {
    const code = execFileSync("git", ["grep", "-hE", "recordNotice\\(", "--", "src/lib", "src/pages", "src/scripts", ":!*.test.ts"], { encoding: "utf8" });
    // The alerts about a customer's sites go through one function, which passes the kind on.
    const missing = NOTICE_KINDS.filter((k) => !(ALERT_KINDS as readonly string[]).includes(k) && !code.includes(`"${k}"`));
    expect(missing).toEqual([]);
    expect(code).toContain("owner.ownerId, kind, title: subject");
  });

  it("shows every switch a customer has", () => {
    const switches = messages.flatMap((m) => ("switch" in m.control ? [m.control.switch] : []));
    expect(new Set(switches)).toEqual(new Set(["notify_email", "notify_weekly_fix", ...ALERT_KINDS]));
  });
});
