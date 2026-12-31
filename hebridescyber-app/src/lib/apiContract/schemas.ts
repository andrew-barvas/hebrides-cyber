// What /api/v1 answers with, as zod schemas. openapi.ts turns them into the
// published OpenAPI file, and openapi.test.ts parses what the routes really
// send with them, so the file can't describe a field that isn't there. Fixed
// words come from the code that uses them, never a second list here.
//
// Adding a field to a response means adding it here: the tests fail on a field
// the contract doesn't name.
import { ACTIVITY_AREAS, type ActivityArea } from "../activityAreas";
import { z } from "zod";
import { SUMMARY_SECTIONS } from "../apiSummary";
import { COVERAGE_STATUSES } from "../engagementCoverage";
import { SOFTWARE_ECOSYSTEMS } from "../softwareListParse";
import { ASSET_KINDS, CONFIDENCES, VERDICTS } from "../threatWatch/reasons";
import { EXPOSURE_STATUSES } from "../threatWatch/transitions";
import { WORK_STATUS_FILTERS } from "../threatWatch/filters";
import { NOT_AFFECTED_JUSTIFICATIONS } from "../threatWatch/vexJustifications";
import { CRITICALITIES, ENVIRONMENTS } from "../targetCriticality";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const severity = z.enum(SEVERITIES);
const time = z.string().describe("ISO 8601 time, UTC");
const loose = (description: string) => z.record(z.string(), z.unknown()).describe(description);

export const errorSchema = z.object({
  error: z.string().describe("What went wrong, in words. May change; test `code` or the status instead."),
  code: z.string().optional().describe("A fixed word for some errors, such as plan_required or insufficient_scope."),
});

// ---- Summary ---------------------------------------------------------------------------------

const count = z.number().int();
export const summarySchema = z.object({
  generated_at: time,
  sites: z.object({ monitored: count, checked_recently: count.describe("With a completed scan in the last 14 days."), not_checked: count, found_not_monitored: count.describe("Hostnames our scans found that you don't monitor. Found doesn't mean proved to be yours.") }).nullable(),
  findings: z
    .object({
      open: count,
      critical: count,
      high: count,
      info: count,
      known_exploited: count.describe("On a flaw CISA lists as exploited somewhere, not necessarily on you."),
      overdue: count.nullable().describe("null when your plan has no fix deadlines, or when could_not_check names deadlines and we couldn't read them."),
      in_progress: count,
      accepted: count.describe("Accepted rather than fixed. Not in open."),
      set_aside: count.describe("Snoozed or marked a false positive. Not in open."),
      complete: z.boolean().describe("false means every count here is a minimum."),
    })
    .nullable(),
  certificates: z.object({ expired: count, expiring_soon: count.describe("30 days or fewer left."), not_known: count }).nullable(),
  uptime: z.object({ down: count, monitored: count, not_known: count }).nullable(),
  threats: z.object({ exposed: count, unsettled: count.describe("Possible, accepted, waiting for a check, or the check failed.") }).nullable(),
  tests: z.object({ active: count }).nullable().describe("Penetration tests authorised or under way."),
  change: z.object({ since: time, found: count, fixed: count }).nullable().describe("The last 7 days."),
  time_to_fix: z.object({ days: count, cases: count, median_days: z.number().nullable().describe("null, never 0, when nothing was fixed.") }).nullable(),
  assets: z.object({ known: count, by_kind: z.array(z.object({ kind: z.enum(ASSET_KINDS), known: count, seen_recently: count.nullable().describe("null for kit you list yourself: nothing we run looks for it.") })) }).nullable(),
  trend: z.object({ since: z.string().describe("A date."), open: count, critical: count }).nullable().describe("Open findings on the oldest day of the last 30 to compare with. null until there is a week of them."),
  attention: z.array(z.object({ key: z.string().describe("A fixed word, such as certs_expired."), count, text: z.string() })).describe("What needs a person, most urgent first."),
  could_not_check: z.array(z.enum(SUMMARY_SECTIONS)).describe("Sections we couldn't read. A null section named here isn't clear, it's unknown; one that isn't named is a section you don't use. deadlines means findings.overdue."),
});

// ---- Sites and devices -----------------------------------------------------------------------

const siteSchema = z.object({
  id: z.string(),
  target_url: z.string(),
  host: z.string().nullable(),
  verified: z.boolean().describe("Whether you have a current proof that it's yours. Without one it isn't scanned."),
  paused: z.boolean().describe("true when it isn't scanned because your plan covers fewer sites."),
  criticality: z.enum(CRITICALITIES),
  environment: z.enum(ENVIRONMENTS).nullable(),
  added_at: time,
});
export const siteListSchema = z.object({ sites: z.array(siteSchema), count: z.number().int() });
export const siteAddedSchema = z.object({
  added: z.boolean().describe("false when it was already monitored."),
  site: siteSchema.describe("www.example.com and example.com count as one site, so this can be the other one."),
});

export const activityListSchema = z.object({
  events: z.array(
    z.object({
      id: z.string().describe("The same event always has the same id."),
      created_at: time,
      action: z.string().describe("A fixed word, such as api_key.created. New ones are added as the product grows."),
      area: z.enum(Object.keys(ACTIVITY_AREAS) as [ActivityArea, ...ActivityArea[]]),
      what: z.string().describe("What happened, in words. The wording can change: match on action."),
      who: z.string().describe("Who did it, in words: an email address, or Hebrides Cyber when it was us."),
      actor: z.string().nullable().describe("The person's id. null when it was us, automatic or someone with a link."),
      actor_email: z.string().nullable(),
      resource_type: z.string().nullable(),
      resource_id: z.string().nullable(),
      metadata: z.record(z.string(), z.unknown()).nullable().describe("Details, which differ by action."),
    })
  ),
  next_cursor: z.string().nullable().describe("Keep it, and send it next time to get only what's new. null when there's nothing yet: send the same request again."),
  has_more: z.boolean().describe("true when there's more to collect now. false when you're up to date."),
});

export const deviceListSchema = z.object({
  devices: z.array(
    z.object({
      id: z.string(),
      name: z.string(),
      hostname: z.string().nullable(),
      os: z.object({ family: z.string().nullable(), name: z.string().nullable(), version: z.string().nullable() }),
      agent_version: z.string().nullable(),
      added_at: time,
      last_seen_at: time.nullable(),
      status: z
        .enum(["passes", "at_risk", "fails", "unknown", "stale", "never_reported", "token_expired"])
        .describe("Against the 14-day patch rule. Only passes is good news: stale, never_reported and token_expired mean there is no current report, and unknown that a report wasn't enough to say."),
      evaluated_at: time.nullable(),
      overdue_count: z.number().int().nullable().describe("null when it has never been checked."),
      due_soon_count: z.number().int().nullable(),
      overdue: z.array(z.object({ kind: z.enum(["pending_update", "cve", "unsupported_os"]), title: z.string(), subject: z.string(), severity: z.string().nullable(), due_by: z.string().nullable().describe("A date.") })).describe("At most 25; overdue_count has them all."),
      gaps: z.array(z.string()).describe("Why the result isn't complete, when it isn't."),
      protection: z
        .object({
          problem_count: z.number().int(),
          items: z.array(
            z.object({
              id: z.string(),
              label: z.string(),
              state: z.enum(["ok", "problem", "unknown", "not_applicable"]).describe("unknown means it couldn't be checked, not that it's fine."),
              detail: z.string().nullable(),
              fix: z.string().nullable().describe("What to do about a problem."),
            }),
          ),
          administrators: z.number().int().nullable().describe("How many accounts can administer the device."),
          started_at: z.string().nullable(),
          restart_needed: z.boolean().nullable(),
          disks: z.array(z.object({ name: z.string(), total_mb: z.number().int(), used_percent: z.number().int() })),
          open_ports: z.array(z.object({ protocol: z.string(), port: z.number().int(), program: z.string() })).nullable().describe("What accepts connections from other machines. A firewall may still refuse them. null when it couldn't be read."),
        })
        .nullable()
        .describe("Security settings, disk space and open ports, as of last_seen_at. null for a device that hasn't sent them, such as a Mac."),
    }),
  ),
  count: z.number().int(),
});

// ---- Scans -----------------------------------------------------------------------------------

export const scanListSchema = z.object({
  scans: z.array(
    z.object({
      scan_id: z.string(),
      target_url: z.string(),
      status: z.string().describe("queued, running, completed, failed or rechecked. A rechecked scan has no score or findings: it isn't a clean scan."),
      created_at: time,
      score: z.number().nullable(),
      summary: z.string().nullable(),
    }),
  ),
  count: z.number().int().describe("On this page."),
  next_cursor: z.string().nullable().describe("Pass it as cursor for the next page. null on the last."),
});

export const scanQueuedSchema = z.object({
  scan_id: z.string(),
  target_url: z.string(),
  status: z.string(),
  message: z.string(),
  deduped: z.literal(true).optional().describe("A scan of this URL was already under way; this is that one."),
});

const triageSchema = z.object({ state: z.string(), reason: z.string(), expires_at: time.nullable(), triaged_at: time });

export const scanReportSchema = z.object({
  scan_id: z.string(),
  target_url: z.string(),
  status: z.string(),
  created_at: time,
  completed_at: time.optional().describe("Absent until the scan has results."),
  score: z.number().nullable(),
  summary: z.string().nullable().optional(),
  summary_by_ai: z.literal(true).optional().describe("Present when AI wrote the summary."),
  counts: z.record(z.string(), z.number().int()).optional().describe("Findings by severity."),
  compared_to_previous_scan: z.boolean().optional().describe("false means \"can't tell what's new\", not \"nothing is new\"."),
  new_finding_count: z.number().int().nullable().optional(),
  fixed_finding_count: z.number().int().nullable().optional(),
  findings: z.array(
    z.object({
      check_id: z.string().nullable(),
      severity,
      title: z.string(),
      detail: z.string(),
      remediation: z.string().nullable(),
      status: z.enum(["new", "unchanged"]).nullable(),
      cve_ids: z.array(z.string()).optional().describe("Empty means checked and none known; absent means never looked up."),
      corroborated_by: z.array(z.object({ tool: z.string(), check_id: z.string(), title: z.string() })).optional(),
      proof_of_exploit: z.object({ confirmed: z.literal(true), evidence: z.string(), validated_at: time.nullable() }).optional().describe("Present only when a follow-up check reproduced the issue."),
      evidence: loose("The redacted request and response behind the finding.").optional(),
      fix_difficulty: z.string().optional(),
      estimated_fix_minutes: z.number().optional(),
      threat_intel: z
        .object({ known_exploited: z.boolean(), kev_cve_ids: z.array(z.string()).optional(), ransomware: z.boolean().optional(), epss: z.number().optional(), epss_percentile: z.number().optional() })
        .optional()
        .describe("CISA KEV and FIRST EPSS. Absent means unknown, not \"not exploited\"."),
      triage: triageSchema.nullable().optional(),
    }),
  ),
  fixed_findings: z.array(z.object({ check_id: z.string().nullable(), severity, title: z.string() })).optional(),
  critical_paths: z.array(loose("Findings that lead on to one another.")),
  threat_watch: loose("The published threats this scan matched when it finished.").optional(),
});

export const planSchema = z.object({
  scanId: z.string(),
  score: z.number(),
  rating: z.string(),
  estimate: z.literal(true).describe("The next scan sets the real score."),
  target: z.object({ rating: z.string(), minScore: z.number() }).nullable(),
  plan: z
    .object({
      reachable: z.boolean(),
      projected: z.number(),
      projectedRating: z.string(),
      fixes: z.array(z.object({ checkId: z.string(), title: z.string(), severity, points: z.number() })),
    })
    .nullable(),
  ifFixed: z.object({ checkIds: z.array(z.string()), projected: z.number(), projectedRating: z.string() }).optional(),
  candidates: z.number().int(),
});

export const trendSchema = z.object({
  host: z.string(),
  points: z.array(z.object({ date: time, score: z.number() })).describe("Oldest first."),
  count: z.number().int(),
});

export const exploitabilitySchema = z.object({
  scanId: z.string(),
  modelVersion: z.string(),
  notAssessed: z.number().int().describe("Findings with no current rating. Not assessed doesn't mean safe."),
  assessments: z.array(loose("One finding's rating: score, band, confidence, and the factors and conditions behind it.")),
});

export const dependencyDiffSchema = z.object({
  status: z.literal("completed"),
  complete: z.boolean().describe("false means something couldn't be checked: don't treat the result as clean."),
  notes: z.array(z.string()),
  packages_added: z.number().int(),
  counts: z.record(z.string(), z.number().int()),
  vulnerabilities: z.array(loose("A vulnerable package this change introduces.")),
  files: z.array(loose("What happened to each lockfile sent.")),
});

// ---- Findings --------------------------------------------------------------------------------

export const findingsSchema = z.object({
  available: z.boolean(),
  sort: z.string(),
  view: z.enum(["grouped", "rows"]),
  totalFindings: z.number().int(),
  page: z.number().int(),
  pageSize: z.number().int(),
  pageCount: z.number().int(),
  total: z.number().int().describe("Entries in this view: findings, or groups with view=grouped."),
  truncated: z.boolean().describe("true means there were more findings than could be read."),
  detailComplete: z.boolean(),
  priorityComplete: z.boolean().optional().describe("Only with sort=priority. false means the order may be off."),
  criticalityAvailable: z.boolean().optional(),
  readOnly: z.boolean(),
  triageAvailable: z.boolean(),
  workAvailable: z.boolean(),
  slaEnabled: z.boolean(),
  facets: loose("How many findings each filter value has."),
  items: z.array(loose("One finding on one site: host, checkId, severity, title, dates, deadline, CVEs, triage and, with sort=priority, its rank and why.")),
  groups: z.array(loose("The same check across sites.")),
});

// ---- Penetration tests (not launched, exploitLaunch.ts) ---------------------------------------

const engagementFields = {
  id: z.string(),
  reference: z.string().describe("The reference on your contract and report."),
  state: z.enum(["booked", "scoped", "authorised", "in_window", "reported", "closed", "aborted"]).describe("in_window means testing may be running, reported that it is over, and aborted that it was stopped."),
  window_start: time.nullable().describe("When testing may start."),
  window_end: time.nullable(),
  created_at: time,
  closed_at: time.nullable(),
  aborted_at: time.nullable(),
  paused: z.boolean().describe("Testing is held until whoever paused it restarts it. Always false once testing is over."),
  report_published_at: time.nullable().describe("null until the report is published."),
  findings: z.object({ total: count, open: count.describe("Not yet shown fixed by a retest, or seen again since."), critical: count, high: count, medium: count, low: count, info: count }).describe("Confirmed findings only."),
};

export const engagementListSchema = z.object({ engagements: z.array(z.object(engagementFields)), next_cursor: z.string().nullable() });

export const engagementSchema = z.object({
  engagement: z.object({
    ...engagementFields,
    scope: z.object({ in_scope: z.array(z.string()), out_of_scope: z.array(z.string()), taken_out: z.array(z.object({ host: z.string(), at: z.string() })), changes: z.array(z.object({ host: z.string(), change: z.enum(["added", "put_back", "taken_out"]), at: z.string() })) }).describe("Systems, by name. `taken_out` were tested only until the time shown. `changes` is every change since the test was authorised, oldest first: a system was tested only while it was in scope."),
    coverage: z
      .array(z.object({ list: z.string().nullable().describe("web, api or cloud."), area: z.string(), name: z.string(), status: z.enum(COVERAGE_STATUSES), reason: z.string().nullable().describe("Why an area doesn't apply. null for any other status.") }))
      .describe("What was tested, area by area."),
    retests: z.array(z.object({ status: z.enum(["requested", "done", "declined", "cancelled"]), requested_at: time, tested_at: time.nullable(), findings: count, fixed: count })).describe("Newest first. Empty until the report is published."),
  }),
});

export const engagementFindingsSchema = z.object({
  findings: z.array(
    z.object({
      host: z.string(),
      title: z.string(),
      severity,
      cvss: z.object({ version: z.enum(["3.1", "4.0"]), score: z.number(), vector: z.string() }).nullable().describe("null when it wasn't scored."),
      area: z.object({ id: z.string(), name: z.string() }).nullable().describe("The test area it belongs to."),
      cves: z.array(z.string()).describe("CVE ids the finding is about. Often empty: most findings have none."),
      status: z.enum(["open", "fixed"]).describe("fixed only when a retest showed it and no scan has seen it since."),
      fix_by: z.string().nullable().describe("The date agreed for fixing it. A date only suggested isn't given."),
      found_at: time,
      remediation: z.string(),
      retest: z.object({ status: z.enum(["not_retested", "fixed", "partly_fixed", "still_present", "could_not_retest"]).describe("Only fixed means fixed. could_not_retest says nothing about the flaw."), tested_at: time.nullable() }),
    }),
  ),
  next_cursor: z.string().nullable(),
});

/** Described in words: engagementReportJson.ts names its fields, and has its own version number. */
export const engagementReportSchema = z.record(z.string(), z.unknown()).describe("The report as data. format is security-testing-report, and version goes up when a field is removed or changes meaning.");

// ---- Threat Watch ----------------------------------------------------------------------------

const yourStatusSchema = z
  .object({
    exposed: z.number().int(),
    possibly_exposed: z.number().int(),
    not_seen: z.number().int(),
    couldnt_check: z.number().int(),
    fixed: z.number().int(),
    check_failed: z.number().int().describe("Of the assets counted here, how many had their last check fail."),
    updated_at: time,
  })
  .nullable()
  .describe("Your assets by answer. null until your account has been checked for this threat.");

const threatFields = {
  slug: z.string(),
  name: z.string(),
  severity: z.string(),
  summary: z.string(),
  kev: z.boolean().describe("At least one of its CVEs is in CISA's exploited list."),
  version: z.number().int(),
  published_at: time,
  version_published_at: time,
  checks: z.array(z.enum(ASSET_KINDS)).describe("The kinds of asset it can be checked on; empty when it can't be checked automatically yet."),
  your_status: yourStatusSchema,
  affects_you: z.boolean(),
};
const step = z.object({ text: z.string(), link_url: z.string().nullable() });

export const threatListSchema = z.object({
  threats: z.array(z.object({ ...threatFields, cves: z.array(z.string()) })),
  next_cursor: z.string().nullable(),
});

export const threatSchema = z.object({
  threat: z.object({
    ...threatFields,
    affected: z.string(),
    fix: z.string(),
    mitigation: z.string().nullable(),
    disclosed_at: time.nullable(),
    cves: z.array(
      z.object({
        cve_id: z.string(),
        kev_date_added: z.string().nullable(),
        kev_ransomware: z.boolean().nullable(),
        epss: z.number().nullable(),
        epss_percentile: z.number().nullable(),
        public_exploit: z.enum(["yes", "no", "unknown"]).describe("unknown means it hasn't been looked up yet."),
      }),
    ),
    guidance: z.object({ fix: z.array(step), after_patch: z.array(step) }),
    sources: z.array(z.object({ kind: z.string(), url: z.string(), title: z.string(), retrieved_at: time.nullable() })),
  }),
});

const exposureFields = {
  id: z.string(),
  asset: z.object({ kind: z.enum(ASSET_KINDS), label: z.string() }),
  verdict: z.enum(VERDICTS).describe("error means it couldn't be checked, never that it's safe."),
  confidence: z.enum(CONFIDENCES),
  reason: z.string(),
  reason_text: z.string(),
  confidence_text: z.string(),
  caveat: z.string().nullable(),
  evidence: z.object({
    source: z.string().nullable(),
    observed: z.unknown(),
    rule_id: z.string().nullable(),
    catalogue_version: z.number().int().nullable(),
    observed_at: time.nullable(),
  }),
  status: z.enum(EXPOSURE_STATUSES).nullable(),
  first_seen_at: time,
  last_checked_at: time,
  last_changed_at: time,
  check_error: z.object({ text: z.string(), at: time }).nullable().describe("Set when the last check failed: the verdict is the last good one."),
};

export const exposureListSchema = z.object({ exposures: z.array(z.object(exposureFields)), next_cursor: z.string().nullable() });

export const allExposuresSchema = z.object({
  exposures: z.array(
    z.object({
      ...exposureFields,
      threat: z.object({ slug: z.string(), name: z.string(), severity: z.string(), kev: z.boolean(), epss: z.number().nullable() }),
      workflow_status: z.enum(WORK_STATUS_FILTERS).nullable().describe("The word the status filter takes."),
      mitigated: z.boolean(),
      priority: z.number(),
      priority_reason: z.string(),
      assignee: z.string().nullable(),
      due_at: time.nullable(),
      overdue: z.boolean(),
      criticality: z.enum(CRITICALITIES),
      environment: z.enum(ENVIRONMENTS).nullable(),
      tags: z.array(z.string()),
    }),
  ),
  next_cursor: z.string().nullable(),
});

const softwareList = z.object({
  id: z.string(),
  name: z.string(),
  format: z.enum(["cyclonedx", "spdx"]),
  status: z.enum(["checked", "check_failed", "not_checked"]).describe("check_failed means the latest check didn't work, so what follows is older or null. It never means clean."),
  checked_at: time.nullable().describe("The last check that worked. ISO 8601 time, UTC"),
  check_failed_at: time.nullable(),
  updated_at: time.describe("When the list was last sent. ISO 8601 time, UTC"),
  parts: z.object({
    total: count,
    checked: count,
    couldnt_check: count.describe("Parts we know nothing about. Not a sign that they are safe."),
    couldnt_check_reasons: z.object({
      no_package_url: count.describe("Nothing says exactly what the part is."),
      no_version: count,
      unsupported_source: count.describe("From somewhere we can't look up, such as a Linux distribution."),
      over_limit: count.describe("Past the most parts one list can hold."),
    }),
  }),
  flaws: z
    .object({
      total: count,
      critical: count,
      high: count,
      medium: count,
      low: count,
      unknown_severity: count.describe("Published flaws whose severity isn't given or couldn't be read."),
      exploited: count.nullable().describe("On CISA's list of flaws used in attacks. Null when that list couldn't be read."),
      set_aside: count.describe("Flaws you said don't affect you, in every part that has them. Not in the counts above."),
    })
    .nullable()
    .describe("Different flaws, each counted once. Null until a check has worked."),
  affected: z
    .array(
      z.object({
        ecosystem: z.enum(SOFTWARE_ECOSYSTEMS),
        name: z.string(),
        version: z.string(),
        fixed_version: z.string().nullable(),
        flaws: z.array(z.object({ id: z.string(), cve_ids: z.array(z.string()), severity: z.enum(["critical", "high", "medium", "low"]).nullable(), exploited: z.boolean().nullable(), summary: z.string(),
          not_affected: z
            .object({
              counts: z.boolean().describe("true when it no longer holds, so the flaw counts again."),
              state: z.enum(["open", "set_aside", "review_due", "now_exploited"]).describe("review_due: its review date has passed. now_exploited: the flaw has been used in attacks since."),
              justification: z.enum(NOT_AFFECTED_JUSTIFICATIONS),
              detail: z.string(),
              review_on: z.string().describe("A date: the last day it holds."),
            })
            .nullable()
            .describe("What you said about this flaw in this part, on the page. null when nothing."),
        })),
      }),
    )
    .nullable()
    .describe("Parts with known flaws, exploited and worst first. Null until a check has worked."),
});
export const softwareListsSchema = z.object({ lists: z.array(softwareList), limit: count.describe("The most lists an account can keep.") });
export const softwareListSavedSchema = z.object({ list: softwareList });

export const exposureUpdatedSchema = z.object({
  exposure: z.object({
    id: z.string(),
    status: z.enum(EXPOSURE_STATUSES).nullable(),
    assignee: z.string().nullable(),
    patched_at: time.nullable(),
    last_changed_at: time,
  }),
});
