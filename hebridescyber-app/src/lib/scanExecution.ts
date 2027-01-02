// Shared "finish a scan" logic: run the checks, write results, mark the scan
// completed, fire webhooks and the Slack change-alert. Extracted out of
// src/functions/run-scan/index.ts (the dashboard's synchronous scan path) so
// the queued-worker path (src/scripts/run-queued-scan-jobs.ts) executes the
// exact same sequence rather than a second copy that can drift — the same
// reasoning as src/lib/scanReport.ts's "one contract" comment.
//
// Callers are responsible for everything BEFORE this: creating the `scans`
// row, verifying ownership, and the SSRF check (validateNoSsrf). This
// function assumes all of that already happened.
import { sendTracked, type ChatChannel } from "./chatAlertHealth";
import { keepChatAlert } from "./chatWaiting";
import { pickRepoForTarget, type RepoConnectionRow } from "./repoTargets";
import type { SupabaseClient } from "@supabase/supabase-js";
import { runAllChecks, summariseResults, scoreFromFindings, generateAiSummary, enrichFindingsWithCvss, enrichFindingsWithThreatIntel, type Finding } from "./scanners";
import { buildScanReport, findPreviousFindings, type ScanReport, type ScanResultRow } from "./scanReport";
import { queueNewFindings } from "./scanEvents";
import { dispatchScanCompletedWebhooks } from "./webhooks";
import { sendSlackAlert, slackAlertMessage } from "./slack";
import { sendTeamsAlert, teamsAlertMessage } from "./msTeams";
import { planIncludes } from "./planAccess";
import { runNuclei } from "../worker/tools/nuclei";
import { pausedCustomChecks, runCustomChecksForOwner, type CustomChecksOutcome } from "./customChecks";
import { runZap } from "../worker/tools/zap";
import { runSqlmap } from "../worker/tools/sqlmap";
import { runCommix } from "../worker/tools/commix";
import { runDalfox } from "../worker/tools/dalfox";
import { runNmap } from "../worker/tools/nmap";
import { runNetworkExposure } from "../worker/tools/networkExposure";
import { buildServiceCveFindings } from "../worker/tools/serviceCve";
import { createCveIndex } from "./cveIndex";
import { objectCveIndexStore } from "./cveIndexObjects";
import { cveIndexObjectStore } from "./objectStore";
import { runSubdomainDiscovery } from "./scanners/subdomains";
import { runHttpProbe, buildHttpProbeFindings, type HttpProbeRecord } from "./scanners/hostProbe";
import { runContentDiscovery, buildContentDiscoveryFindings, type ContentDiscoveryHit } from "../worker/tools/contentDiscovery";
import { runCredentialSpray, buildCredentialSprayFindings, type SprayCredential } from "../worker/tools/credentialSpray";
import { runDeepTls, PLATFORM_TLS_TECHNOLOGIES } from "./scanners/deepTls";
import { scanRepositoryForSecrets } from "./scanners/secretScan";
import { scanDependencyManifest } from "./scanners/dependencyManifest";
import { scanDockerBaseImage } from "./scanners/dockerBaseImage";
import { scanTrivyImage, scanTrivyConfig } from "./scanners/trivyScan";
import { runSast } from "../worker/tools/sast";
import { runWorkflowSecurity } from "../worker/tools/workflowSecurity";
import { runScorecard } from "../worker/tools/scorecard";
import { checkAuthenticated, buildAuthenticatedFindings } from "./scanners/authenticatedCheck";
import { checkApiSignedIn } from "./scanners/apiSignedIn";
import { readSavedLogin, signInToSite, type SavedLogin, type SavedLoginRow, type SiteLogin } from "./scanners/siteLogin";
import { runWhatWaf } from "../worker/tools/whatwaf";
import { runWpScanCli } from "../worker/tools/wpscan";
import { runCmsMap } from "../worker/tools/cmsmap";
import { runPhoton } from "../worker/tools/photon";
import { runGospider } from "../worker/tools/gospider";
import { runZapAjaxSpider } from "../worker/tools/zapAjaxSpider";
import { runMetadataLeakCheck } from "../worker/tools/metadataLeak";
import { runKiterunner } from "../worker/tools/kiterunner";
import { runArjun } from "../worker/tools/arjun";
import { runSessionCheck } from "../worker/tools/sessionCheck";
import { runJwtAnalysis } from "../worker/tools/jwtAnalysis";
import { runBadsecrets } from "../worker/tools/badsecrets";
import { runKatana } from "../worker/tools/katana";
import { nucleiRemediation, sqlmapRemediation, commixRemediation, dalfoxRemediation, nmapDangerousPortRemediation, WAF_NOT_DETECTED, WPSCAN_CONFIG_BACKUP, WPSCAN_DB_EXPORT, WPSCAN_TIMTHUMB, wpScanThemeVulnerabilityRemediation, cmsmapVulnerabilityRemediation, cmsmapMisconfigRemediation, METADATA_LEAK_EMAIL, METADATA_LEAK_INTERNAL_IP, METADATA_LEAK_PATH, METADATA_LEAK_AUTHOR, METADATA_LEAK_SOFTWARE, METADATA_LEAK_GPS, HIDDEN_ENDPOINT_DISCOVERED, KITERUNNER_HIDDEN_ENDPOINT, ARJUN_HIDDEN_PARAMETER, NO_RATE_LIMIT, SESSION_FIXATION, IDOR_INDICATOR, WEAK_SESSION_TOKEN, JWT_NONE_ALGORITHM, JWT_NO_EXPIRATION, JWT_WEAK_SECRET, JWT_SENT_OVER_HTTP, JWT_EXPOSED_IN_URL, strixRemediation, cairnRemediation } from "./scanners/remediationText";
import { getComplianceRefs } from "./scanners/compliance";
import { applyAttackRefs } from "./scanners/attackMap";
import { getFixDifficulty, estimateFixMinutes } from "./scanners/fixDifficulty";
import { activeTestingEnabled } from "./activeTesting";
import { applyActiveTestingSwitch, resolveToolConfig, isNonIntrusiveProfile, needsActiveTesting, notRunForLeftOut, EXTENDED_TOOL_NAMES, type ScanProfile, type ExtendedToolName } from "./scanProfiles";
import { applyKillSwitch, disabledToolsForScan, loadKillSwitchRows } from "./toolKillSwitch";
import { getCmsType } from "./scanners/fingerprint";
import { syncAssetInventory } from "./assetInventory";
import { registerScanHosts } from "./assetRegister/hooks";
import { runEstateScreenshots } from "./estateScreenshots";
import { sendAttackSurfaceAlerts, monitoredDomain } from "./attackSurfaceMonitor";
import { sendServiceChangeAlerts } from "./serviceChangeAlerts";
import type { ScanEvidence } from "./siteChanges";
import { runEasmDiscovery } from "./easmDiscovery";
import { loadHostReview, type HostReview } from "./hostReview";
import { sendLookalikeDomainAlerts } from "./lookalikeDomainMonitor";
import type { ReconResult } from "./scanners/recon";
import { sendCriticalAlertEmail } from "./scanAlerts";
import { sendScanCompletionEmail } from "./scanCompletionEmail";
import { autoCloseFixedFindingTickets } from "./ticketAutoClose";
import { canDetectFromResults, hostOf, syncFindingLifecycle } from "./findingLifecycle";
import { assessFindings, attachExploitability, type ExploitabilityAssessment } from "./exploitability";
import { persistAssessments, supersedeAssessments } from "./exploitability/persist";
import { consolidateFindings } from "./findingConsolidation";
import { readToolchain } from "./toolchain";
import { redirectOnlyFindings } from "./scanners/redirectOnlyTarget";
import { enrichWithProofOfExploit } from "./scanners/proofOfExploit";
import { applyExploitability } from "./scanners/exploitabilityVerdict";
import { recordUsage } from "./accountUsage";
import { aiCallsLeft } from "./ai/allowance";
import { isAiConfigured } from "./ai/call";
import { triageIfEnabled } from "./scanners/aiTriage";
import type { SiteHealth } from "./siteHealth";
import { sendSlowSiteAlert } from "./slowSiteAlerts";
import { playwrightDomVerifier } from "./scanners/xssConfirm";
import { EMPTY_TRIAGE_INDEX, excludeFalsePositives, loadTriageIndexForTarget, type TriageIndex } from "./findingTriage";
import { sendSlaAlerts } from "./slaAlerts";
import { triggerOncallAlerts, resolveOncallAlerts } from "./oncallAlerts";
import { pushNewCriticals } from "./pushAlerts";
import { logAuditEvent } from "./audit";
import { assertNotHalted, currentHalt } from "./toolHalt";
import type { LeftOutResult, SpeedLimitResult } from "./checkGaps";
import { currentLeftOut } from "./leftOut";
import { forwardToSiem } from "./siemIntegration";
import { runCloudPostureChecks } from "./scanners/cloudPosture";
import { runProwlerIam } from "../worker/tools/prowlerIam";
import { runM365PostureChecks } from "./scanners/m365Posture";
import { runWorkspacePostureChecks } from "./scanners/workspacePosture";
import { runStrix } from "../worker/tools/strix";
import { runCairn } from "../worker/tools/cairn";
import { checkApiSpecInjection } from "./scanners/apiSpec";
import { saveForSure } from "./saveForSure";
import { snapshotScanThreatWatch } from "./threatWatch/scanSnapshotLoad";
import type { StoredScanResults } from "./threatWatch/assets";
import type { ScanThreatWatch } from "./threatWatch/scanSnapshot";

export type ScanProgress = {
  phase: "base" | "extended" | "enrichment" | "complete";
  checks_completed: string[];
  checks_total: number;
  current_check: string | null;
  elapsed_ms: number;
};

async function updateScanProgress(
  supabaseAdmin: SupabaseClient,
  scanId: string,
  progress: ScanProgress,
): Promise<void> {
  try {
    await supabaseAdmin.from("scans").update({ progress }).eq("id", scanId);
  } catch { /* best-effort — never block the scan */ }
}

export type ScanExecutionResult =
  | { ok: true; score: number; summary: string; report: ScanReport }
  | { ok: false; error: string };

export type ExecuteScanOptions = {
  /**
   * Which of the extended-tool suite's tools run for this scan — replaces
   * the old binary runExtendedTools:boolean flag (all 14 tools or none) with
   * a named profile. "safe" (the default) runs none of them — explicit
   * opt-in, not "on wherever the binaries happen to be installed". These
   * tools take 1-3 minutes each and need real binaries/a ZAP daemon that
   * only the GitHub Actions queue worker actually has (see
   * .github/workflows/scheduled-scans.yml) — the dashboard's synchronous
   * run-scan Function and the public API must never wait on them, so they
   * never pass anything but "safe". Each tool already degrades to
   * "not_configured" on its own when its binary/daemon is missing (see
   * src/worker/tools/*.ts), but this option means that's never load-bearing
   * for correctness — a future environment that happens to have nmap
   * installed still won't trigger it for the dashboard path. See
   * src/lib/scanProfiles.ts for the profile → tool-list mapping.
   */
  profile?: ScanProfile;
  /** Per-scan overrides on top of `profile`'s tool list — see scan_bundles. */
  toolOverrides?: Partial<Record<ExtendedToolName, boolean>>;
  /**
   * Re-check exploitable-looking findings (open redirect, CORS, exposed file,
   * reflected XSS) with a few harmless requests and mark the ones that
   * reproduce as confirmed (`metadata.proofOfExploit`). Defaults on for every
   * profile except "safe" and "exposure" (isNonIntrusiveProfile), so on-demand
   * and public-API scans and managed exposure reviews never send them;
   * `DISABLE_PROOF_OF_EXPLOIT=1` turns it off everywhere. See proofOfExploit.ts.
   */
  confirmExploits?: boolean;
  /**
   * Don't mark the scan failed when it fails: the queue worker decides whether
   * it is tried again first (scanJobFailure.ts), and a page polling the scan
   * would otherwise see "failed" for one that is about to be retried.
   */
  leaveFailureToCaller?: boolean;
  /** Make none of the scan's AI calls (summary, triage), which are billed per use. Set on an automatic retry. */
  skipAi?: boolean;
};

/** Best-effort: never fails a scan, and a failed or skipped check leaves a finding unconfirmed (never "disproved"). */
export async function confirmExploitable(targetUrl: string, findings: Finding[]): Promise<Finding[]> {
  if (process.env.DISABLE_PROOF_OF_EXPLOIT === "1") return findings;
  try {
    return await enrichWithProofOfExploit(targetUrl, findings, { verifyDom: playwrightDomVerifier });
  } catch {
    return findings;
  }
}

// Ports whose presence alone is worth a critical finding, regardless of what
// nmap's service-detection guessed — an unauthenticated database or Docker
// daemon exposed to the internet needs no further probing to be dangerous.
const DANGEROUS_TOOL_PORTS = new Set([2375, 2376, 6379, 9200, 27017, 2379]);

/**
 * Runs the real active-scanning tool suite and shapes its output into
 * Finding[] the same way the rest of the scanner suite does — including
 * checkId, which the original BullMQ-worker sketch (src/worker/runner.ts)
 * never set, so none of these findings could ever participate in the
 * New/Fixed scan-to-scan diff. Ported here rather than left in runner.ts
 * because runner.ts's queue (BullMQ+Redis) was never wired to anything —
 * see docs/decisions/ENGINEERING-LOG-2026-08.md.
 */
export async function runExtendedTools(
  targetUrl: string,
  githubRepo: string | null,
  savedLogin: SavedLogin | null,
  detectedTechnologies: string[],
  requestedTools: Record<ExtendedToolName, boolean>,
  supabaseAdmin: SupabaseClient,
  ownerId: string,
  /** Pages the base crawl already visited; katana checks only the others. */
  crawledUrls: string[] = [],
  /** The profile promises no test payloads (isNonIntrusiveProfile): nuclei and deepTls run restricted, ZAP passive-only. */
  profileIsNonIntrusive = false,
  /**
   * Document and image links the base crawl recorded (robots.txt honoured),
   * for the metadata check; null when the crawl failed, so "no documents"
   * is never inferred from a crawl that read nothing.
   */
  crawlDocumentUrls: string[] | null = null,
  /** The customer's decisions on found hosts (hostReview.ts). Null: unreadable, so none is contacted. */
  review: HostReview | null = null
): Promise<{ extended: Record<string, unknown>; findings: Finding[]; supersedesReconSubdomains: boolean }> {
  // Every scan and recheck comes through here, so the active-testing switch is
  // applied here too, whatever the caller worked out from the profile.
  const heldBack = !activeTestingEnabled();
  const toolConfig = { ...applyActiveTestingSwitch(requestedTools) };
  if (currentLeftOut()) for (const name of notRunForLeftOut(toolConfig)) toolConfig[name] = false;
  const nonIntrusive = profileIsNonIntrusive || heldBack;

  // Each entry below is gated on toolConfig.<name> — a disabled tool
  // resolves to exactly the same "not_configured"/"not_applicable" shape
  // its own module already returns when its binary/repo/credential is
  // missing, so the ~150-line findings-derivation block after this
  // Promise.allSettled needs no changes: a profile-disabled tool is
  // indistinguishable from "not available in this environment," which
  // that code already handles correctly by pushing nothing.
  // Signed in once, at the last moment: some tokens only last a few minutes.
  const login: Promise<SiteLogin> = toolConfig.authCheck || toolConfig.apiSignedIn ? signInToSite(savedLogin) : Promise.resolve({ state: "none" });

  const detectedCmsType = getCmsType(
    detectedTechnologies.map((name) => ({ name, category: "", version: null, confidence: "medium" as const, source: "html" as const }))
  );

  const [
    nucleiResult,
    zapResult,
    sqlmapResult,
    commixResult,
    dalfoxResult,
    nmapResult,
    networkExposureResult,
    subdomainsResult,
    deepTlsResult,
    secretScanResult,
    dependencyManifestResult,
    dockerBaseImageResult,
    trivyImageResult,
    trivyConfigResult,
    sastResult,
    workflowSecurityResult,
    scorecardResult,
    authCheckResult,
    apiSignedInResult,
    whatwafResult,
    wpscanResult,
    cmsmapResult,
    photonResult,
    gospiderResult,
    zapAjaxSpiderResult,
    kiterunnerResult,
    arjunResult,
    sessionCheckResult,
    jwtAnalysisResult,
    strixResult,
    cairnResult,
    apiSpecInjectionResult,
    badsecretsResult,
    katanaResult,
  ] = await Promise.allSettled([
    toolConfig.nuclei
      ? runNuclei(targetUrl, detectedTechnologies, { nonIntrusive })
      : Promise.resolve({ status: "not_configured" as const, findings: [] as Finding[] }),
    toolConfig.zap ? runZap(targetUrl, { passiveOnly: nonIntrusive }) : Promise.resolve({ status: "not_configured" as const, alerts: [] as never[] }),
    toolConfig.sqlmap
      ? runSqlmap(targetUrl)
      : Promise.resolve({ status: "not_configured" as const, vulnerable: false as const, findings: [] as never[] }),
    // Same "dedicated tool beyond ZAP's generic active-scan rules" precedent
    // as sqlmap above, applied to OS command injection.
    toolConfig.commix
      ? runCommix(targetUrl)
      : Promise.resolve({ status: "not_configured" as const, vulnerable: false as const, findings: [] as never[] }),
    // Same precedent: a dedicated tool for XSS depth, beyond ZAP's generic rules.
    toolConfig.dalfox
      ? runDalfox(targetUrl)
      : Promise.resolve({ status: "not_configured" as const, findings: [] as never[] }),
    toolConfig.nmap
      ? runNmap(targetUrl)
      : Promise.resolve({ status: "not_configured" as const, host: targetUrl, ports: [] as never[] }),
    // Broad port discovery (naabu top-1000) → nmap -sV on whatever's open,
    // each identified service matched against the local CVE index (object
    // storage, cveIndexObjects.ts).
    toolConfig.networkExposure
      ? cveIndexObjectStore(supabaseAdmin).then((store) => runNetworkExposure(targetUrl, { cveIndex: createCveIndex(objectCveIndexStore(store)) }))
      : Promise.resolve({ status: "not_configured" as const, host: targetUrl, ports: [] as never[] }),
    toolConfig.subdomains
      ? review
        ? runSubdomainDiscovery(targetUrl, review.isRejected)
        : Promise.resolve({ status: "error" as const, subdomains: [] as [], findings: [] as [], note: "Your decisions on found hosts couldn't be read, so none were checked." })
      : Promise.resolve({ status: "not_configured" as const, subdomains: [] as never[], findings: [] as Finding[] }),
    toolConfig.deepTls
      ? runDeepTls(targetUrl, {
          platformManagedTls: detectedTechnologies.some((t) => (PLATFORM_TLS_TECHNOLOGIES as readonly string[]).includes(t)),
          nonIntrusive,
        })
      : Promise.resolve({ status: "not_configured" as const, host: targetUrl, findings: [] as Finding[] }),
    // All five of these are only attempted when the scan owner has a row in
    // repo_connections — see sql/migrations/009_repo_connections.sql — AND
    // the resolved profile/bundle enables them. secretScan.ts/
    // dependencyManifest.ts/dockerBaseImage.ts/trivyScan.ts are pure
    // { githubRepo } functions specifically so this call site is the only
    // place that needs to know where the repo name comes from.
    toolConfig.secretScan && githubRepo
      ? scanRepositoryForSecrets({ githubRepo })
      : Promise.resolve({
          status: "not_configured" as const,
          repo: githubRepo ?? "",
          findings: [] as Finding[],
          note: githubRepo ? "Disabled by scan profile." : "No repository linked to this site.",
        }),
    toolConfig.dependencyManifest && githubRepo
      ? scanDependencyManifest({ githubRepo })
      : Promise.resolve({
          status: "not_applicable" as const,
          repo: githubRepo ?? "",
          findings: [] as Finding[],
          note: githubRepo ? "Disabled by scan profile." : "No repository linked to this site.",
        }),
    toolConfig.dockerBaseImage && githubRepo
      ? scanDockerBaseImage({ githubRepo })
      : Promise.resolve({
          status: "not_applicable" as const,
          repo: githubRepo ?? "",
          findings: [] as Finding[],
          note: githubRepo ? "Disabled by scan profile." : "No repository linked to this site.",
        }),
    // Fills the real-installed-package-CVE gap dockerBaseImage.ts's own
    // header comment explicitly declines to fill (text-only tag checks,
    // not a real registry pull + package-database match).
    toolConfig.trivyImage && githubRepo
      ? scanTrivyImage({ githubRepo })
      : Promise.resolve({
          status: "not_applicable" as const,
          repo: githubRepo ?? "",
          findings: [] as Finding[],
          note: githubRepo ? "Disabled by scan profile." : "No repository linked to this site.",
        }),
    // IaC misconfiguration scanning (Terraform/Kubernetes/Dockerfile) — no
    // existing scanner covers this at all.
    toolConfig.trivyConfig && githubRepo
      ? scanTrivyConfig({ githubRepo })
      : Promise.resolve({
          status: "not_applicable" as const,
          repo: githubRepo ?? "",
          findings: [] as Finding[],
          note: githubRepo ? "Disabled by scan profile." : "No repository linked to this site.",
        }),
    // Static code analysis — Opengrep engine with our own rule pack
    // (sast-rules/; see src/worker/tools/sast.ts for the licensing reason).
    toolConfig.sast && githubRepo
      ? runSast({ githubRepo })
      : Promise.resolve({
          status: "not_applicable" as const,
          repo: githubRepo ?? "",
          findings: [] as Finding[],
          note: githubRepo ? "Disabled by scan profile." : "No repository linked to this site.",
        }),
    // GitHub Actions workflow security — zizmor, a real third-party tool
    // (see src/worker/tools/workflowSecurity.ts).
    toolConfig.workflowSecurity && githubRepo
      ? runWorkflowSecurity({ githubRepo })
      : Promise.resolve({
          status: "not_applicable" as const,
          repo: githubRepo ?? "",
          findings: [] as Finding[],
          note: githubRepo ? "Disabled by scan profile." : "No repository linked to this site.",
        }),
    // OpenSSF Scorecard's published results for a public connected repo
    // (src/worker/tools/scorecard.ts); a private repo's name is never sent.
    toolConfig.scorecard && githubRepo
      ? runScorecard({ githubRepo })
      : Promise.resolve({
          status: "not_applicable" as const,
          repo: githubRepo ?? "",
          findings: [] as Finding[],
          note: githubRepo ? "Disabled by scan profile." : "No repository linked to this site.",
        }),
    // Sprint 3, first slice — same "pure function over an explicit input"
    // shape as the GitHub-backed checks above, so this call site is the only
    // place that needs to know where the credential comes from.
    toolConfig.authCheck
      ? login.then((l) => (l.state === "failed" ? { status: "error" as const, note: l.note } : checkAuthenticated(targetUrl, l.state === "ready" ? l.credential : null)))
      : Promise.resolve({ status: "not_applicable" as const, note: "Disabled by scan profile." }),
    toolConfig.apiSignedIn
      ? login.then((l) => (l.state === "failed" ? { status: "error" as const, note: l.note, findings: [] as Finding[] } : l.state === "ready" ? checkApiSignedIn(targetUrl, l.credential, supabaseAdmin, ownerId) : { status: "not_applicable" as const, findings: [] as Finding[] }))
      : Promise.resolve({ status: "not_applicable" as const, findings: [] as Finding[] }),
    toolConfig.whatwaf
      ? runWhatWaf(targetUrl)
      : Promise.resolve({ status: "not_configured" as const }),
    toolConfig.wpscan && detectedCmsType === "wordpress"
      ? runWpScanCli(targetUrl)
      : Promise.resolve({ status: "not_configured" as const, findings: [] as never[] }),
    toolConfig.cmsmap && detectedCmsType
      ? runCmsMap(targetUrl, detectedCmsType)
      : Promise.resolve({ status: "not_applicable" as const, findings: [] as never[], note: detectedCmsType ? "Disabled by scan profile." : "No CMS detected." }),
    toolConfig.photon
      ? runPhoton(targetUrl)
      : Promise.resolve({ status: "not_configured" as const }),
    toolConfig.gospider
      ? runGospider(targetUrl)
      : Promise.resolve({ status: "not_configured" as const }),
    toolConfig.zapAjaxSpider
      ? runZapAjaxSpider(targetUrl)
      : Promise.resolve({ status: "not_configured" as const }),
    toolConfig.kiterunner
      ? runKiterunner(targetUrl)
      : Promise.resolve({ status: "not_configured" as const }),
    toolConfig.arjun
      ? runArjun(targetUrl)
      : Promise.resolve({ status: "not_configured" as const }),
    toolConfig.sessionCheck
      ? runSessionCheck(targetUrl)
      : Promise.resolve({ status: "not_configured" as const }),
    toolConfig.jwtAnalysis
      ? runJwtAnalysis(targetUrl)
      : Promise.resolve({ status: "not_configured" as const }),
    toolConfig.strix
      ? runStrix(targetUrl)
      : Promise.resolve({ status: "not_configured" as const, findings: [] as never[] }),
    // AGPL-3.0 isolation: Cairn runs as a standalone binary via subprocess.
    // No linking, no embedding, no shared libraries. See cairn.ts header.
    toolConfig.cairn
      ? runCairn(targetUrl)
      : Promise.resolve({ status: "not_configured" as const, findings: [] as never[] }),
    // API spec injection checks — SQL injection and XSS against spec-documented parameters
    toolConfig.apiSpecInjection
      ? checkApiSpecInjection(targetUrl, supabaseAdmin, ownerId)
      : Promise.resolve({ status: "not_configured" as const, findings: [] as Finding[], endpointsTested: 0 as const, specSource: "none" as const }),
    // Known framework secrets (AGPL tool, run unmodified as a separate
    // program, passive mode only — see badsecrets.ts header).
    toolConfig.badsecrets
      ? runBadsecrets(targetUrl)
      : Promise.resolve({ status: "not_configured" as const, findings: [] as Finding[], note: "Disabled by scan profile." }),
    // JS-aware page discovery; the crawler's page checks on what it finds
    // (katana.* namespace — see katana.ts header for why not crawl seeds).
    toolConfig.katana
      ? runKatana(targetUrl, crawledUrls)
      : Promise.resolve({ status: "not_configured" as const, findings: [] as Finding[], note: "Disabled by scan profile." }),
  ]);

  // httpx runs AFTER the batch, not inside it: it probes the hostnames the
  // subdomain step discovered, so it needs that result first. Hosts that
  // resolved (or weren't resolution-checked) are worth a live-HTTP probe; one
  // that definitively did not resolve is skipped, and so is one the customer
  // hasn't accepted yet: until then it only gets passive checks. The target
  // itself is always probed (runHttpProbe prepends it).
  const subdomainsValue = subdomainsResult.status === "fulfilled" ? subdomainsResult.value : null;
  const probeHosts =
    subdomainsValue && subdomainsValue.status === "completed"
      ? subdomainsValue.subdomains.filter((s) => s.resolves !== false && review?.isAccepted(s.host)).map((s) => s.host)
      : [];
  const httpxResult = toolConfig.httpx
    ? { ...(await runHttpProbe(targetUrl, probeHosts)), ...(review ? {} : { incompleteChecks: ["http-probe.live", "http-probe.live-additional"] }) }
    : { status: "not_configured" as const, results: [] as HttpProbeRecord[] };

  // Content discovery (ffuf) — offensive-only; the profile gate + the worker's
  // Tier A + authorization check decide whether toolConfig.contentDiscovery is
  // ever true. Independent of the batch (probes the target directly).
  const contentDiscoveryResult = toolConfig.contentDiscovery
    ? await runContentDiscovery(targetUrl)
    : { status: "not_configured" as const, hits: [] as ContentDiscoveryHit[] };

  // Credential spraying (hydra) — offensive-only, and additionally no-ops to
  // not_configured unless the owner has supplied a designated test account +
  // password list + login-form spec (see credentialSpray.ts). UNVERIFIED in CI.
  const credentialSprayResult = toolConfig.credentialSpray
    ? await runCredentialSpray(targetUrl)
    : { status: "not_configured" as const, found: [] as SprayCredential[] };

  const extended = {
    httpx: httpxResult,
    contentDiscovery: contentDiscoveryResult,
    credentialSpray: credentialSprayResult,
    nuclei: nucleiResult.status === "fulfilled" ? nucleiResult.value : { status: "error", findings: [], note: String(nucleiResult.reason) },
    zap: zapResult.status === "fulfilled" ? zapResult.value : { status: "error", alerts: [], note: String(zapResult.reason) },
    sqlmap: sqlmapResult.status === "fulfilled" ? sqlmapResult.value : { status: "error", vulnerable: false, findings: [], note: String(sqlmapResult.reason) },
    commix: commixResult.status === "fulfilled" ? commixResult.value : { status: "error", vulnerable: false, findings: [], note: String(commixResult.reason) },
    dalfox: dalfoxResult.status === "fulfilled" ? dalfoxResult.value : { status: "error", findings: [], note: String(dalfoxResult.reason) },
    nmap: nmapResult.status === "fulfilled" ? nmapResult.value : { status: "error", ports: [], note: String(nmapResult.reason) },
    networkExposure: networkExposureResult.status === "fulfilled" ? networkExposureResult.value : { status: "error" as const, host: targetUrl, ports: [], note: String(networkExposureResult.reason) },
    subdomains: subdomainsResult.status === "fulfilled" ? subdomainsResult.value : { status: "error", subdomains: [], findings: [], note: String(subdomainsResult.reason) },
    deepTls: deepTlsResult.status === "fulfilled" ? deepTlsResult.value : { status: "error", host: targetUrl, findings: [], note: String(deepTlsResult.reason) },
    secretScan: secretScanResult.status === "fulfilled" ? secretScanResult.value : { status: "error", repo: githubRepo ?? "", findings: [], note: String(secretScanResult.reason) },
    dependencyManifest: dependencyManifestResult.status === "fulfilled" ? dependencyManifestResult.value : { status: "error", repo: githubRepo ?? "", findings: [], note: String(dependencyManifestResult.reason) },
    dockerBaseImage: dockerBaseImageResult.status === "fulfilled" ? dockerBaseImageResult.value : { status: "error", repo: githubRepo ?? "", findings: [], note: String(dockerBaseImageResult.reason) },
    trivyImage: trivyImageResult.status === "fulfilled" ? trivyImageResult.value : { status: "error", repo: githubRepo ?? "", findings: [], note: String(trivyImageResult.reason) },
    trivyConfig: trivyConfigResult.status === "fulfilled" ? trivyConfigResult.value : { status: "error", repo: githubRepo ?? "", findings: [], note: String(trivyConfigResult.reason) },
    sast: sastResult.status === "fulfilled" ? sastResult.value : { status: "error", repo: githubRepo ?? "", findings: [], note: String(sastResult.reason) },
    workflowSecurity: workflowSecurityResult.status === "fulfilled" ? workflowSecurityResult.value : { status: "error", repo: githubRepo ?? "", findings: [], note: String(workflowSecurityResult.reason) },
    scorecard: scorecardResult.status === "fulfilled" ? scorecardResult.value : { status: "error" as const, repo: githubRepo ?? "", findings: [], note: String(scorecardResult.reason) },
    authCheck: authCheckResult.status === "fulfilled" ? authCheckResult.value : { status: "error" as const, note: String(authCheckResult.reason) },
    apiSignedIn: apiSignedInResult.status === "fulfilled" ? apiSignedInResult.value : { status: "error" as const, note: String(apiSignedInResult.reason), findings: [] as Finding[] },
    whatwaf: whatwafResult.status === "fulfilled" ? whatwafResult.value : { status: "error" as const, note: String(whatwafResult.reason) },
    wpscan: wpscanResult.status === "fulfilled" ? wpscanResult.value : { status: "error" as const, findings: [], note: String(wpscanResult.reason) },
    cmsmap: cmsmapResult.status === "fulfilled" ? cmsmapResult.value : { status: "error" as const, findings: [], note: String(cmsmapResult.reason) },
    photon: photonResult.status === "fulfilled" ? photonResult.value : { status: "error" as const, note: String(photonResult.reason) },
    gospider: gospiderResult.status === "fulfilled" ? gospiderResult.value : { status: "error" as const, note: String(gospiderResult.reason) },
    zapAjaxSpider: zapAjaxSpiderResult.status === "fulfilled" ? zapAjaxSpiderResult.value : { status: "error" as const, note: String(zapAjaxSpiderResult.reason) },
    kiterunner: kiterunnerResult.status === "fulfilled" ? kiterunnerResult.value : { status: "error" as const, note: String(kiterunnerResult.reason) },
    arjun: arjunResult.status === "fulfilled" ? arjunResult.value : { status: "error" as const, note: String(arjunResult.reason) },
    sessionCheck: sessionCheckResult.status === "fulfilled" ? sessionCheckResult.value : { status: "error" as const, note: String(sessionCheckResult.reason) },
    jwtAnalysis: jwtAnalysisResult.status === "fulfilled" ? jwtAnalysisResult.value : { status: "error" as const, note: String(jwtAnalysisResult.reason) },
    strix: strixResult.status === "fulfilled" ? strixResult.value : { status: "error", findings: [], note: String(strixResult.reason) },
    cairn: cairnResult.status === "fulfilled" ? cairnResult.value : { status: "error", findings: [], note: String(cairnResult.reason) },
    apiSpecInjection: apiSpecInjectionResult.status === "fulfilled" ? apiSpecInjectionResult.value : { status: "error", findings: [], note: String(apiSpecInjectionResult.reason) },
    badsecrets: badsecretsResult.status === "fulfilled" ? badsecretsResult.value : { status: "error" as const, findings: [] as Finding[], note: String(badsecretsResult.reason) },
    katana: katanaResult.status === "fulfilled" ? katanaResult.value : { status: "error" as const, findings: [] as Finding[], note: String(katanaResult.reason) },
  };

  const findings: Finding[] = [];

  if (extended.nuclei.status === "completed") {
    for (const f of extended.nuclei.findings) {
      findings.push({
        checkId: `nuclei.finding:${f.templateId || f.title}`,
        severity: f.severity,
        title: `[Nuclei] ${f.title}`,
        detail: f.detail,
        remediation: nucleiRemediation(f.templateId),
        cveIds: f.cveIds,
        ...(f.matchedAt || f.matchers ? { metadata: { ...(f.matchedAt ? { matchedAt: f.matchedAt } : {}), ...(f.matchers ? { matchers: f.matchers } : {}) } } : {}),
      });
    }
  }

  // The account's own nuclei checks (Agency and Tier A), run only where nuclei
  // is, and never under a non-intrusive profile: a customer template may send
  // POST bodies and payload lists, which the exposure profile promises not to.
  // What ran is kept with the scan: findingLifecycle.ts needs it to call one fixed.
  const customChecks: CustomChecksOutcome =
    toolConfig.nuclei && !nonIntrusive ? await runCustomChecksForOwner(supabaseAdmin, ownerId, targetUrl) : { findings: [], record: { status: "not_configured" } };
  findings.push(...customChecks.findings);
  (extended as Record<string, unknown>).customNuclei = customChecks.record;

  // ZAP's own alert.solution is real, evidenced, per-finding remediation
  // from its own knowledge base — runZap() (src/worker/tools/zap.ts) attaches
  // it directly as Finding.remediation, so there's nothing to add here.
  if (extended.zap.status === "completed" && "findings" in extended.zap) {
    findings.push(...extended.zap.findings);
  }

  if (extended.sqlmap.status === "completed" && extended.sqlmap.vulnerable) {
    for (const f of extended.sqlmap.findings) {
      // GET keeps the original id; the same name in another place gets its own.
      const key = f.place.toUpperCase() === "GET" ? f.parameter : `${f.parameter}:${f.place.toLowerCase()}`;
      const where = f.url ? ` on ${f.url}` : "";
      const how = f.techniques.length > 0 ? ` Techniques that worked: ${f.techniques.join(", ")}.` : "";
      findings.push({
        checkId: `sqlmap.sqli:${key}`,
        severity: "critical",
        title: `[sqlmap] SQL injection — param: ${f.parameter}`,
        detail: `DBMS: ${f.dbms ?? "unknown"}. The ${f.place} parameter "${f.parameter}"${where} is vulnerable to SQL injection.${how}`,
        remediation: sqlmapRemediation(f.dbms, { place: f.place, techniques: f.techniques }),
      });
    }
  }

  if (extended.commix.status === "completed" && extended.commix.vulnerable) {
    for (const f of extended.commix.findings) {
      // GET keeps the original id; the same name in another place gets its own.
      const key = f.place.toUpperCase() === "GET" ? f.parameter : `${f.parameter}:${f.place.toLowerCase()}`;
      findings.push({
        checkId: `commix.command-injection:${key}`,
        severity: "critical",
        title: `[commix] OS command injection — param: ${f.parameter}`,
        detail: `The ${f.place} parameter "${f.parameter}" is vulnerable to OS command injection.`,
        remediation: commixRemediation(),
      });
    }
  }

  if (extended.dalfox.status === "completed") {
    for (const f of extended.dalfox.findings) {
      findings.push({
        checkId: `dalfox.reflected-xss:${f.param}`,
        severity: f.severity,
        title: `[dalfox] Reflected XSS — param: ${f.param}`,
        detail: `The "${f.param}" parameter is reflected in a position where it executes as script. Payload: ${f.payload}. ${f.evidence}`,
        remediation: dalfoxRemediation(),
      });
    }
  }

  if (extended.nmap.status === "completed") {
    for (const p of extended.nmap.ports) {
      if (DANGEROUS_TOOL_PORTS.has(p.port)) {
        findings.push({
          checkId: `nmap.dangerous-port:${p.port}`,
          severity: "critical",
          title: `[nmap] Dangerous port open: ${p.port}/${p.protocol} (${p.service})`,
          detail: `Service "${p.service}" is publicly reachable on port ${p.port}. This commonly indicates an unprotected database or Docker daemon.`,
          remediation: nmapDangerousPortRemediation(p.port),
        });
      }
    }
  }

  // Network exposure (naabu top-1000 → nmap -sV): one finding per discovered
  // open port carrying real risk. "info" ports (80/443/expected services) are
  // left out — they'd flood the report without evidencing a problem. A port's
  // risk/service comes from portRisk.ts, the same table ports.ts uses.
  if (extended.networkExposure.status === "completed") {
    for (const p of extended.networkExposure.ports) {
      if (p.risk === "info") continue;
      const version = p.version ? ` (${p.version})` : "";
      findings.push({
        checkId: `network-exposure.open-port:${p.port}`,
        severity: p.risk,
        title: `[network] Open port ${p.port}/${p.protocol} — ${p.service}${version}`,
        detail: `Port discovery (naabu top-1000) found port ${p.port} open, and service detection identified it as ${p.service}${version}. ${p.reason}`,
        remediation: nmapDangerousPortRemediation(p.port),
      });
    }
    // Known CVEs and end of life for each identified service (serviceCve.ts).
    // A lookup that couldn't run is in networkExposure.incompleteChecks, so
    // lifecycle leaves last scan's service-cve findings as they were.
    findings.push(...buildServiceCveFindings(extended.networkExposure.serviceCves));
  }
  // ssh-audit, tlsx and zone-transfer findings (exposureHelpers.ts). A CDN-fronted
  // host still gets its zone-transfer result.
  if (extended.networkExposure.status === "completed" || extended.networkExposure.status === "not_applicable") {
    findings.push(...extended.networkExposure.findings);
  }

  // subdomains.ts (Subfinder) and deepTls.ts (testssl.sh) already emit
  // fully-formed Finding[] with their own checkId namespaces, same as ZAP.
  if (extended.subdomains.status === "completed") {
    findings.push(...extended.subdomains.findings);
  }
  // httpx: live-host inventory for the discovered subdomains (its own findings
  // are built here, like ZAP's, since the module returns records not Findings).
  if (extended.httpx.status === "completed") {
    findings.push(...buildHttpProbeFindings(targetUrl, extended.httpx.results));
  }
  if (extended.contentDiscovery.status === "completed") {
    findings.push(...buildContentDiscoveryFindings(extended.contentDiscovery.hits));
  }
  if (extended.credentialSpray.status === "completed") {
    findings.push(...buildCredentialSprayFindings(extended.credentialSpray.found));
  }
  if (extended.deepTls.status === "completed") {
    findings.push(...extended.deepTls.findings);
  }
  if (extended.secretScan.status === "completed") {
    findings.push(...extended.secretScan.findings);
  }
  if (extended.dependencyManifest.status === "completed") {
    findings.push(...extended.dependencyManifest.findings);
  }
  if (extended.dockerBaseImage.status === "completed") {
    findings.push(...extended.dockerBaseImage.findings);
  }
  if (extended.trivyImage.status === "completed") {
    findings.push(...extended.trivyImage.findings);
  }
  if (extended.trivyConfig.status === "completed") {
    findings.push(...extended.trivyConfig.findings);
  }
  // sast.ts already builds full Finding[] (checkId, severity, remediation).
  if (extended.sast.status === "completed") {
    findings.push(...extended.sast.findings);
  }
  // workflowSecurity.ts (zizmor) already builds full Finding[] too.
  if (extended.workflowSecurity.status === "completed") {
    findings.push(...extended.workflowSecurity.findings);
  }
  if (extended.scorecard.status === "completed") {
    findings.push(...extended.scorecard.findings);
  }
  if (extended.badsecrets.status === "completed") {
    findings.push(...extended.badsecrets.findings);
  }
  // A "partial" katana run still reports what it saw; lifecycle treats it as
  // not-run, so nothing it didn't visit is marked fixed.
  if (extended.katana.status === "completed" || extended.katana.status === "partial") {
    findings.push(...extended.katana.findings);
  }
  findings.push(...buildAuthenticatedFindings(extended.authCheck));
  // Kept whatever its status: each was seen. Lifecycle decides what its silence means.
  findings.push(...extended.apiSignedIn.findings);

  // WAF detection findings. Only "completed" carries evidence either way:
  // runWhatWaf() returns "error" for output it can't read, and lifecycle
  // treats that as not-run, so last scan's whatwaf.* findings stay as they were.
  if (extended.whatwaf.status === "completed") {
    const waf = extended.whatwaf;
    if (waf.waf) {
      findings.push({
        checkId: "whatwaf.waf-detected",
        severity: "info",
        title: `[WhatWaf] WAF detected: ${waf.waf}`,
        detail: `A web application firewall (${waf.waf}${waf.vendor ? `, ${waf.vendor}` : ""}) is protecting this application. ${waf.evidence}`,
      });
    } else {
      // Info: having no WAF is a missing extra layer, not a weakness in the site.
      findings.push({
        checkId: "whatwaf.no-waf",
        severity: "info",
        title: "[WhatWaf] No Web Application Firewall detected",
        detail: `No WAF was detected protecting this application. ${waf.evidence} A WAF is an optional extra layer against common web attacks, so this doesn't affect the score.`,
        remediation: WAF_NOT_DETECTED,
      });
    }
  }

  // WPScan CLI findings
  if (extended.wpscan.status === "completed" && "findings" in extended.wpscan) {
    const wpscanFindings = (extended.wpscan as { status: "completed"; findings: Array<{ type: string; title: string; detail: string; severity: string; slug?: string; cveIds?: string[]; fixedIn?: string }> }).findings;
    for (const f of wpscanFindings) {
      const slugKey = f.slug ?? f.title.replace(/\s+/g, "-").toLowerCase().slice(0, 40);
      let checkId: string;
      let remediation: string;

      if (f.title.includes("config backup")) {
        checkId = `wpscan.config-backup:${slugKey}`;
        remediation = WPSCAN_CONFIG_BACKUP;
      } else if (f.title.includes("database export")) {
        checkId = `wpscan.db-export:${slugKey}`;
        remediation = WPSCAN_DB_EXPORT;
      } else if (f.title.includes("TimThumb")) {
        checkId = `wpscan.timthumb:${slugKey}`;
        remediation = WPSCAN_TIMTHUMB;
      } else {
        checkId = `wpscan.theme-vulnerability:${slugKey}`;
        remediation = wpScanThemeVulnerabilityRemediation(f.slug ?? "unknown", f.fixedIn ?? null);
      }

      findings.push({
        checkId,
        severity: (f.severity as Finding["severity"]) || "medium",
        title: `[WPScan] ${f.title}`,
        detail: f.detail,
        remediation,
        cveIds: f.cveIds,
      });
    }
  }

  // CMSmap findings
  if (extended.cmsmap.status === "completed" && "findings" in extended.cmsmap) {
    const cmsmapFindings = (extended.cmsmap as { status: "completed"; cmsType: string; findings: Array<{ type: string; title: string; detail: string; severity: string; checkName?: string; cveIds?: string[] }> });
    for (const f of cmsmapFindings.findings) {
      const checkName = f.checkName ?? f.title.replace(/\s+/g, "-").toLowerCase().slice(0, 40);
      const checkId = f.type === "vulnerability"
        ? `cmsmap.vulnerability:${checkName}`
        : `cmsmap.misconfiguration:${checkName}`;

      findings.push({
        checkId,
        severity: (f.severity as Finding["severity"]) || "medium",
        title: f.title,
        detail: f.detail,
        remediation: f.type === "vulnerability"
          ? cmsmapVulnerabilityRemediation(cmsmapFindings.cmsType)
          : cmsmapMisconfigRemediation(cmsmapFindings.cmsType),
        cveIds: f.cveIds,
      });
    }
  }

  // Photon — OSINT URL/email/social harvesting (inventory, not vulnerabilities)
  const photonAssets: Array<{ type: string; value: string }> = [];
  if (extended.photon.status === "completed" && "assets" in extended.photon) {
    const assets = (extended.photon as { status: "completed"; assets: Array<{ type: string; value: string }> }).assets;
    photonAssets.push(...assets);
    const emails = assets.filter((a) => a.type === "email");
    const jsEndpoints = assets.filter((a) => a.type === "js-endpoint");
    if (emails.length > 0) {
      findings.push({
        checkId: `photon.emails-discovered`,
        severity: "info",
        title: `[Photon] ${emails.length} email address${emails.length > 1 ? "es" : ""} discovered`,
        detail: `Emails found on the target: ${emails.slice(0, 5).map((e) => e.value).join(", ")}${emails.length > 5 ? ` (+${emails.length - 5} more)` : ""}`,
      });
    }
    if (jsEndpoints.length > 0) {
      findings.push({
        checkId: `photon.js-endpoints-discovered`,
        severity: "info",
        title: `[Photon] ${jsEndpoints.length} JavaScript endpoint${jsEndpoints.length > 1 ? "s" : ""} extracted`,
        detail: `Endpoints extracted from JS files: ${jsEndpoints.slice(0, 5).map((e) => e.value).join(", ")}${jsEndpoints.length > 5 ? ` (+${jsEndpoints.length - 5} more)` : ""}`,
      });
    }
  }

  // Gospider — fast web crawling and JS endpoint discovery (inventory)
  const gospiderEndpoints: Array<{ type: string; value: string }> = [];
  if (extended.gospider.status === "completed" && "endpoints" in extended.gospider) {
    const endpoints = (extended.gospider as { status: "completed"; endpoints: Array<{ type: string; value: string; source: string }> }).endpoints;
    gospiderEndpoints.push(...endpoints);
    const jsEps = endpoints.filter((e) => e.type === "js-endpoint");
    const s3Refs = endpoints.filter((e) => e.type === "aws-s3");
    if (jsEps.length > 0) {
      findings.push({
        checkId: `gospider.js-endpoints-discovered`,
        severity: "info",
        title: `[Gospider] ${jsEps.length} hidden API endpoint${jsEps.length > 1 ? "s" : ""} found in JavaScript`,
        detail: `Endpoints discovered via JS analysis: ${jsEps.slice(0, 5).map((e) => e.value).join(", ")}${jsEps.length > 5 ? ` (+${jsEps.length - 5} more)` : ""}`,
      });
    }
    if (s3Refs.length > 0) {
      findings.push({
        checkId: `gospider.aws-s3-reference`,
        severity: "low",
        title: `[Gospider] ${s3Refs.length} AWS S3 reference${s3Refs.length > 1 ? "s" : ""} found`,
        detail: `S3 bucket references discovered: ${s3Refs.slice(0, 3).map((e) => e.value).join(", ")}`,
      });
    }
  }

  // ZAP AJAX Spider — JS-aware crawling discovers endpoints the traditional spider misses
  if (extended.zapAjaxSpider.status === "completed" && "urls" in extended.zapAjaxSpider) {
    const urls = (extended.zapAjaxSpider as { status: "completed"; urls: string[] }).urls;
    if (urls.length > 0) {
      findings.push({
        checkId: `zapAjaxSpider.hidden-endpoint`,
        severity: "info",
        title: `[ZAP AJAX Spider] ${urls.length} additional endpoint${urls.length > 1 ? "s" : ""} discovered`,
        detail: `The AJAX spider discovered ${urls.length} URL${urls.length > 1 ? "s" : ""} not found by the traditional spider. These may include client-side-rendered routes and API endpoints.`,
        remediation: HIDDEN_ENDPOINT_DISCOVERED,
      });
    }
  }

  // Metadata leak — checks files discovered by the base crawl, Photon and
  // Gospider for metadata leakage. Under `exposure` only the base crawl's
  // links feed it: gospider is not in that profile, since it ignores
  // robots.txt and Lookout's copy promises to respect it.
  const allDiscoveredFileUrls = [
    ...new Set([
      ...(crawlDocumentUrls ?? []),
      ...photonAssets.filter((a) => a.type === "url").map((a) => a.value),
      ...gospiderEndpoints.filter((e) => e.type === "url").map((e) => e.value),
    ]),
  ];
  if (toolConfig.metadataLeak && allDiscoveredFileUrls.length === 0 && crawlDocumentUrls !== null) {
    // The crawl read the site and found nothing to check: an honest clean
    // result, which lets last scan's metadata findings resolve.
    (extended as Record<string, unknown>).metadataLeak = { status: "completed", findings: [] };
  } else if (toolConfig.metadataLeak && allDiscoveredFileUrls.length === 0) {
    (extended as Record<string, unknown>).metadataLeak = { status: "error", note: "The site crawl failed, so no documents could be found to check." };
  } else if (toolConfig.metadataLeak) {
    try {
      const metadataResult = await runMetadataLeakCheck(allDiscoveredFileUrls);
      (extended as Record<string, unknown>).metadataLeak = metadataResult;
      if (metadataResult.status === "completed") {
        const remediationMap: Record<string, string> = {
          email: METADATA_LEAK_EMAIL,
          "internal-ip": METADATA_LEAK_INTERNAL_IP,
          path: METADATA_LEAK_PATH,
          author: METADATA_LEAK_AUTHOR,
          software: METADATA_LEAK_SOFTWARE,
          gps: METADATA_LEAK_GPS,
        };
        for (const f of metadataResult.findings) {
          findings.push({
            checkId: `metadataLeak.${f.type}:${f.url}`,
            severity: f.type === "internal-ip" ? "medium" : f.type === "email" || f.type === "gps" ? "low" : "info",
            title: `[Metadata] ${f.type === "email" ? "Email address" : f.type === "internal-ip" ? "Internal IP address" : f.type === "path" ? "Filesystem path" : f.type === "author" ? "Author name" : f.type === "gps" ? "GPS location" : "Software version"} leaked in document`,
            detail: `Found "${f.value}" in metadata of ${f.url}`,
            remediation: remediationMap[f.type],
          });
        }
      }
    } catch {
      (extended as Record<string, unknown>).metadataLeak = { status: "error", note: "Metadata check failed" };
    }
  } else {
    (extended as Record<string, unknown>).metadataLeak = { status: "not_configured" };
  }

  // Kiterunner — API endpoint brute-force discovery
  if (extended.kiterunner.status === "completed" && "endpoints" in extended.kiterunner) {
    const endpoints = (extended.kiterunner as { status: "completed"; endpoints: Array<{ method: string; path: string; statusCode: number }> }).endpoints;
    if (endpoints.length > 0) {
      findings.push({
        checkId: `kiterunner.hidden-api-endpoint`,
        severity: "medium",
        title: `[Kiterunner] ${endpoints.length} hidden API endpoint${endpoints.length > 1 ? "s" : ""} discovered`,
        detail: `Undocumented API endpoints found via wordlist brute-forcing: ${endpoints.slice(0, 5).map((e) => `${e.method} ${e.path} (${e.statusCode})`).join(", ")}${endpoints.length > 5 ? ` (+${endpoints.length - 5} more)` : ""}`,
        remediation: KITERUNNER_HIDDEN_ENDPOINT,
      });
    }
  }

  // Arjun — HTTP parameter discovery
  if (extended.arjun.status === "completed" && "parameters" in extended.arjun) {
    const params = (extended.arjun as { status: "completed"; parameters: Array<{ url: string; method: string; params: string[] }> }).parameters;
    for (const p of params) {
      if (p.params.length > 0) {
        findings.push({
          checkId: `arjun.hidden-parameter:${p.url}`,
          severity: "low",
          title: `[Arjun] ${p.params.length} hidden parameter${p.params.length > 1 ? "s" : ""} found on ${p.url}`,
          detail: `Hidden ${p.method} parameters discovered: ${p.params.join(", ")}`,
          remediation: ARJUN_HIDDEN_PARAMETER,
        });
      }
    }
  }

  // Session / business logic checks
  if (extended.sessionCheck.status === "completed" && "findings" in extended.sessionCheck) {
    const sessionFindings = (extended.sessionCheck as { status: "completed"; findings: Array<{ type: string; detail: string; url: string }> }).findings;
    const remediationMap: Record<string, string> = {
      "no-rate-limit": NO_RATE_LIMIT,
      "session-fixation": SESSION_FIXATION,
      "idor-indicator": IDOR_INDICATOR,
      "weak-session-token": WEAK_SESSION_TOKEN,
    };
    for (const f of sessionFindings) {
      findings.push({
        checkId: `sessionCheck.${f.type}:${f.url}`,
        severity: f.type === "idor-indicator" ? "high" : f.type === "session-fixation" ? "high" : "medium",
        title: `[Session] ${f.type === "no-rate-limit" ? "No rate limiting on login endpoint" : f.type === "session-fixation" ? "Possible session fixation" : f.type === "idor-indicator" ? "IDOR indicator detected" : f.type === "weak-session-token" ? `Session cookie "${f.url}" looks predictable` : f.type}`,
        detail: f.detail,
        remediation: remediationMap[f.type],
      });
    }
  }

  // JWT security analysis — decoding only, never a forged/replayed token.
  if (extended.jwtAnalysis.status === "completed" && "findings" in extended.jwtAnalysis) {
    const jwtFindings = (extended.jwtAnalysis as { status: "completed"; findings: Array<{ type: string; detail: string; url: string }> }).findings;
    const jwtRemediationMap: Record<string, string> = {
      "none-algorithm": JWT_NONE_ALGORITHM,
      "no-expiration": JWT_NO_EXPIRATION,
      "weak-secret": JWT_WEAK_SECRET,
      "sent-over-http": JWT_SENT_OVER_HTTP,
      "exposed-in-url": JWT_EXPOSED_IN_URL,
    };
    const jwtSeverityMap: Record<string, Finding["severity"]> = {
      "none-algorithm": "critical",
      "weak-secret": "critical",
      "no-expiration": "high",
      "sent-over-http": "high",
      "exposed-in-url": "medium",
    };
    const jwtTitleMap: Record<string, string> = {
      "none-algorithm": "JWT accepts the 'none' algorithm (unsigned token)",
      "no-expiration": "JWT has no expiration claim",
      "weak-secret": "JWT signed with a known weak secret",
      "sent-over-http": "JWT transmitted over plain HTTP",
      "exposed-in-url": "JWT exposed in a URL",
    };
    for (const f of jwtFindings) {
      findings.push({
        checkId: `jwt-analysis.${f.type}:${f.url}`,
        severity: jwtSeverityMap[f.type] ?? "medium",
        title: `[JWT] ${jwtTitleMap[f.type] ?? f.type}`,
        detail: f.detail,
        remediation: jwtRemediationMap[f.type],
      });
    }
  }

  // Strix AI pentest — LLM-validated findings with proof-of-concept exploits
  if (extended.strix.status === "completed" && "findings" in extended.strix) {
    const strixFindings = (extended.strix as { status: "completed"; findings: Array<{ severity: string; title: string; detail: string; vulnClass: string; exploit: string; agentRemediation: string }> }).findings;
    for (const f of strixFindings) {
      const exploitNote = f.exploit ? `\n\nProof of concept:\n${f.exploit}` : "";
      findings.push({
        checkId: `strix.finding:${f.vulnClass || f.title}`,
        severity: (f.severity as Finding["severity"]) || "medium",
        title: `[Strix AI] ${f.title}`,
        detail: `${f.detail}${exploitNote}`,
        remediation: f.agentRemediation || strixRemediation(f.vulnClass),
      });
    }
  }

  // Cairn autonomous exploitation — AGPL-3.0 isolated via subprocess
  if (extended.cairn.status === "completed" && "findings" in extended.cairn) {
    const cairnFindings = (extended.cairn as { status: "completed"; findings: Array<{ severity: string; title: string; detail: string; vulnClass: string; evidence: string; endpoint: string; cveIds: string[]; exploitSteps: string[] }> }).findings;
    for (const f of cairnFindings) {
      const stepsNote = f.exploitSteps.length > 0
        ? `\n\nExploit chain:\n${f.exploitSteps.map((s, i) => `${i + 1}. ${s}`).join("\n")}`
        : "";
      const evidenceNote = f.evidence ? `\n\nEvidence: ${f.evidence}` : "";
      findings.push({
        checkId: `cairn.finding:${f.vulnClass || f.title}`,
        severity: (f.severity as Finding["severity"]) || "high",
        title: `[Cairn] ${f.title}`,
        detail: `${f.detail}${evidenceNote}${stepsNote}`,
        remediation: cairnRemediation(f.vulnClass),
        cveIds: f.cveIds.length > 0 ? f.cveIds : undefined,
      });
    }
  }

  // API spec injection checks — findings are already fully formed with
  // checkId and remediation, same pattern as ZAP/deepTls/subdomains.
  if (extended.apiSpecInjection.status === "completed" && "findings" in extended.apiSpecInjection) {
    findings.push(...(extended.apiSpecInjection as { status: "completed"; findings: Finding[] }).findings);
  }

  // recon.ts's base checkDns pass already reports a single "N subdomains
  // found via crt.sh" finding (recon.subdomains-found). When Subfinder also
  // ran and found anything, its per-host findings are strictly more useful
  // (evidence-scored severity, takeover/sensitive-host detection, New/Fixed
  // diffing per host) — the caller drops the recon.ts summary finding in
  // that case so one report never lists both.
  const supersedesReconSubdomains =
    extended.subdomains.status === "completed" && "total" in extended.subdomains && extended.subdomains.total > 0;

  // Recorded with the scan, so a finding an earlier active run made isn't called
  // fixed by a passive one that couldn't have seen it (findingLifecycle.ts).
  if (heldBack) {
    for (const result of [extended.nuclei, extended.zap, extended.deepTls]) if (result.status === "completed") Object.assign(result, { activeTestingOff: true });
    for (const f of findings) if (/^(?:nuclei|zap|deep-tls)\./.test(f.checkId ?? "")) f.metadata = { ...f.metadata, foundWithoutActiveTesting: true };
  }

  return { extended, findings, supersedesReconSubdomains };
}

/**
 * The repository and sign-in the extended tools use for this site. Throws when
 * either can't be read: without them the repo checks would look unconfigured
 * and the site would be scanned signed out, as if the customer had set up neither.
 */
async function loadSiteSettings(
  supabaseAdmin: SupabaseClient,
  scanId: string,
  ownerId: string,
  targetUrl: string
): Promise<{ githubRepo: string | null; savedLogin: SavedLogin | null }> {
  // Only the repository linked to THIS site (migration 077, repoTargets.ts).
  // Using the newest connection whatever the site put one repo's findings on
  // every site the owner monitors.
  const { data: repoRows, error: repoError } = await supabaseAdmin
    .from("repo_connections")
    .select("github_repo, target_host, connected_at")
    .eq("owner", ownerId);
  if (repoError) throw new Error(`Could not read the site's linked repository: ${repoError.message}`);
  const githubRepo = pickRepoForTarget((repoRows ?? []) as RepoConnectionRow[], targetUrl);

  // target_auth_credentials is keyed by monitored_target_id, not (owner,
  // target_url). A non-"safe" profile only comes from the scheduled path
  // (resolveScanConfig() in run-queued-scan-jobs.ts), which starts from a
  // monitored_targets row, so this join is real, not speculative.
  const { data: monitoredTarget, error: targetError } = await supabaseAdmin
    .from("monitored_targets")
    .select("id")
    .eq("owner", ownerId)
    .eq("target_url", targetUrl)
    .maybeSingle();
  if (targetError) throw new Error(`Could not read the site's settings: ${targetError.message}`);
  if (!monitoredTarget) return { githubRepo, savedLogin: null };

  const { data: credRow, error: credError } = await supabaseAdmin
    .from("target_auth_credentials")
    // Everything, so a scan that starts just before migration 189 reaches the database still reads the row.
    .select("*")
    .eq("monitored_target_id", monitoredTarget.id)
    .maybeSingle();
  if (credError) throw new Error(`Could not read the site's sign-in details: ${credError.message}`);
  // Secrets are stored encrypted (legacy plaintext passes through). A sign-in
  // that can't be decrypted, because the key is missing or rotated, makes the
  // signed-in checks an error; ciphertext is never used as the credential.
  const savedLogin = readSavedLogin(credRow as SavedLoginRow | null);
  if (savedLogin?.type === "unreadable") console.error(`[scanExecution] Could not decrypt the saved sign-in for scan ${scanId}; the signed-in checks can't run.`);
  return { githubRepo, savedLogin };
}

export async function executeScan(
  supabaseAdmin: SupabaseClient,
  scanId: string,
  ownerId: string,
  targetUrl: string,
  options: ExecuteScanOptions = {}
): Promise<ScanExecutionResult> {
  // Phase 1: the part that determines success/failure. Anything thrown here
  // means the scan itself didn't complete, so marking the row 'failed' is
  // correct.
  let score: number;
  let summary: string;
  let findings: Finding[];
  let extended: Record<string, unknown> | undefined;
  let threatWatch: ScanThreatWatch | undefined;
  // The base checks' own results, so finding lifecycle can tell which of
  // them actually ran (an errored check's silence is not a fix).
  let baseResults: Record<string, unknown> | undefined;
  let stored: ScanResultRow["results"] = {};
  // Which findings the extended suite produced — finding lifecycle needs it
  // so a passive scan can never mark an active-tool finding fixed.
  const extendedCheckIds = new Set<string>();
  // The owner's active triage for this site (findingTriage.ts), loaded just
  // before scoring. Empty before migration 046 or if the read fails.
  let triage: TriageIndex = EMPTY_TRIAGE_INDEX;

  const profile: ScanProfile = options.profile ?? "safe";

  const scanStartTime = Date.now();

  const countAiCall = () => void recordUsage(supabaseAdmin, ownerId, "ai_call");
  // Read once: a scan makes a handful of calls at most.
  const mayUseAi = !options.skipAi && (!isAiConfigured() || (await aiCallsLeft(supabaseAdmin, ownerId)));

  await supabaseAdmin.from("scans").update({ started_at: new Date().toISOString() }).eq("id", scanId);

  await logAuditEvent(supabaseAdmin, {
    actorId: ownerId,
    ownerId,
    action: "scan.started",
    resourceType: "scan",
    resourceId: scanId,
    metadata: { target_url: targetUrl, scan_profile: profile },
  });

  const BASE_CHECK_NAMES = ["tls", "headers", "dns", "exposure", "directoryListing", "cloudMisconfig", "fingerprint", "ports", "recon", "safeBrowsing", "waybackDiscovery", "hibp", "playwright", "webapp", "wpVulnDb", "endOfLife", "subdomainCerts", "scriptInventory", "crawl", "backendExposure", "graphql", "businessLogic", "aiTools"];
  // Derived from EXTENDED_TOOL_NAMES, never a literal: this was a hand-typed
  // 26 against 36 real tool keys, so every non-safe scan under-reported its
  // own progress total. A literal just drifts again on the next tool added.
  const totalChecks =
    profile !== "safe" ? BASE_CHECK_NAMES.length + EXTENDED_TOOL_NAMES.length : BASE_CHECK_NAMES.length;

  await updateScanProgress(supabaseAdmin, scanId, {
    phase: "base",
    checks_completed: [],
    checks_total: totalChecks,
    current_check: "TLS, headers, DNS, exposure...",
    elapsed_ms: 0,
  });

  try {
    // Read before anything contacts the site, so a failed read costs no scan
    // traffic. "safe" (every on-demand scan) uses none of it, so skips the reads.
    const siteSettings = profile === "safe" ? null : await loadSiteSettings(supabaseAdmin, scanId, ownerId, targetUrl);
    const review = await loadHostReview(supabaseAdmin, ownerId);
    const results = await runAllChecks(targetUrl, supabaseAdmin, ownerId, review);
    // A cancelled scan goes no further than the checks already under way.
    assertNotHalted();
    baseResults = results;
    // Stored with the scan, so the report and the next comparison know what wasn't looked at.
    const own = currentLeftOut();
    const leftOut: LeftOutResult | null = own ? { status: "checked", paths: own.paths, notRun: [], since: own.since ?? null } : null;
    if (leftOut) Object.assign(results, { leftOut });
    ({ findings } = summariseResults(results));

    await updateScanProgress(supabaseAdmin, scanId, {
      phase: profile !== "safe" ? "extended" : "enrichment",
      checks_completed: BASE_CHECK_NAMES,
      checks_total: totalChecks,
      current_check: profile !== "safe" ? "Running extended tool suite..." : "Enriching findings...",
      elapsed_ms: Date.now() - scanStartTime,
    });

    if (siteSettings) {
      const { githubRepo, savedLogin } = siteSettings;

      // Feeds nuclei's technology-scoped -tags filter (Sprint 5) — see
      // src/worker/tools/nuclei.ts's header for why this replaced firing
      // nuclei's entire default template set at every target.
      const detectedTechnologies = results.fingerprint.status === "checked" ? results.fingerprint.technologies.map((t) => t.name) : [];

      // Admin per-tool kill switch (migration 055): a tool an admin has
      // globally disabled is forced off here, after the profile resolves, so
      // a flapping or abusive tool stops running on every scan without a
      // deploy. A read that fails (an error answer or a throw) never fails
      // the scan: the passive tools still run, but the offensive-only tools
      // are switched off, since we can't tell whether an admin stopped them
      // (audit gap G-04). The offensive.all row switches all of them off.
      const killRows = await loadKillSwitchRows(supabaseAdmin);
      if (killRows === null) console.error("[scan] tool kill-switch read failed; offensive-only tools switched off for this scan");
      const disabledTools = disabledToolsForScan(killRows);
      const toolConfig = applyKillSwitch(resolveToolConfig(profile, options.toolOverrides), disabledTools);
      // A partial crawl that found no documents can't say there are none.
      const crawl = results.crawl;
      const crawlDocumentUrls =
        crawl && crawl.status !== "error" && (crawl.status === "checked" || (crawl.documentUrls?.length ?? 0) > 0)
          ? (crawl.documentUrls ?? [])
          : null;
      if (leftOut) leftOut.notRun = notRunForLeftOut(toolConfig);
      const toolOutcome = await runExtendedTools(targetUrl, githubRepo, savedLogin, detectedTechnologies, toolConfig, supabaseAdmin, ownerId, crawl && crawl.status !== "error" ? crawl.pages.map((p) => p.url) : [], isNonIntrusiveProfile(profile), crawlDocumentUrls, review);
      extended = toolOutcome.extended;
      assertNotHalted();
      // Said in the report (checkGaps.ts), so their silence doesn't read as a clean result.
      if (needsActiveTesting(null, profile, options.toolOverrides)) extended.customNuclei = await pausedCustomChecks(supabaseAdmin, ownerId);
      if ((extended.zap as { status?: string } | undefined)?.status === "completed") toolOutcome.findings.push(...redirectOnlyFindings(targetUrl, crawl));
      if (toolOutcome.supersedesReconSubdomains) {
        findings = findings.filter((f) => f.checkId !== "recon.subdomains-found");
      }
      findings = [...findings, ...toolOutcome.findings];
      for (const f of toolOutcome.findings) if (f.checkId) extendedCheckIds.add(f.checkId);
      // summariseResults() already ran its own compliance-mapping and
      // fix-difficulty passes over the base-suite findings; extended-tool
      // findings are appended after that returns, so they need the same
      // passes applied here — see src/lib/scanners/compliance.ts's and
      // fixDifficulty.ts's headers for why these are final passes over
      // checkId rather than something each push site sets itself.
      for (const finding of toolOutcome.findings) {
        const refs = getComplianceRefs(finding.checkId);
        if (refs.length > 0) finding.complianceRefs = refs;

        const difficulty = getFixDifficulty(finding.checkId);
        if (difficulty) {
          finding.fixDifficulty = difficulty;
          finding.estimatedFixMinutes = estimateFixMinutes(difficulty);
        }
      }
      applyAttackRefs(toolOutcome.findings);

      // E-32: Cloud posture scanning — runs separately from runExtendedTools
      // because it needs supabaseAdmin + ownerId (not targetUrl).
      if (toolConfig.cloudPosture) {
        try {
          const cpResult = await runCloudPostureChecks(supabaseAdmin, ownerId);
          if (extended) (extended as Record<string, unknown>).cloudPosture = cpResult;
          if (cpResult.status === "checked") {
            for (const finding of cpResult.findings) {
              const refs = getComplianceRefs(finding.checkId);
              if (refs.length > 0) finding.complianceRefs = refs;
              const difficulty = getFixDifficulty(finding.checkId);
              if (difficulty) {
                finding.fixDifficulty = difficulty;
                finding.estimatedFixMinutes = estimateFixMinutes(difficulty);
              }
            }
            applyAttackRefs(cpResult.findings);
            findings.push(...cpResult.findings);
            for (const f of cpResult.findings) if (f.checkId) extendedCheckIds.add(f.checkId);
          }
        } catch {
          if (extended) (extended as Record<string, unknown>).cloudPosture = { status: "error", note: "Cloud posture check failed" };
        }
      }

      // Prowler IAM / privilege-escalation posture (src/worker/tools/prowlerIam.ts).
      // Same reason to live here: it needs supabaseAdmin + ownerId. Findings
      // from a partly failed run are still real evidence, so they are kept;
      // the "error" status stops them (and last scan's) being read as fixed.
      if (toolConfig.prowler) {
        try {
          const pr = await runProwlerIam(supabaseAdmin, ownerId);
          if (extended) (extended as Record<string, unknown>).prowler = pr;
          if ("findings" in pr && pr.findings.length > 0) {
            for (const finding of pr.findings) {
              const refs = getComplianceRefs(finding.checkId);
              if (refs.length > 0) finding.complianceRefs = refs;
            }
            findings.push(...pr.findings);
            for (const f of pr.findings) if (f.checkId) extendedCheckIds.add(f.checkId);
          }
        } catch {
          if (extended) (extended as Record<string, unknown>).prowler = { status: "error", note: "Prowler IAM check failed", findings: [], accounts: [] };
        }
      }

      // P1-4: Microsoft 365 / Entra ID posture. Like cloud posture, it is keyed on
      // the owner's connected tenant rather than the target. On "error" the
      // findings that were evidenced still land, but the status keeps
      // findingLifecycle.ts from closing anything the failed reads missed.
      if (toolConfig.m365) {
        try {
          const m365Result = await runM365PostureChecks(supabaseAdmin, ownerId);
          if (extended) (extended as Record<string, unknown>).m365 = m365Result;
          if (m365Result.status === "checked" || m365Result.status === "error") {
            for (const finding of m365Result.findings) {
              const refs = getComplianceRefs(finding.checkId);
              if (refs.length > 0) finding.complianceRefs = refs;
              const difficulty = getFixDifficulty(finding.checkId);
              if (difficulty) {
                finding.fixDifficulty = difficulty;
                finding.estimatedFixMinutes = estimateFixMinutes(difficulty);
              }
            }
            applyAttackRefs(m365Result.findings);
            findings.push(...m365Result.findings);
            for (const f of m365Result.findings) if (f.checkId) extendedCheckIds.add(f.checkId);
          }
        } catch {
          if (extended) (extended as Record<string, unknown>).m365 = { status: "error", note: "Microsoft 365 posture check failed" };
        }
      }

      // Google Workspace posture (scanners/workspacePosture.ts), the same shape as
      // Microsoft 365: keyed on the owner's connection, dark until OT-58.
      if (toolConfig.workspace) {
        try {
          const ws = await runWorkspacePostureChecks(supabaseAdmin, ownerId);
          if (extended) (extended as Record<string, unknown>).workspace = ws;
          if (ws.status === "checked" || ws.status === "error") {
            for (const finding of ws.findings) {
              const refs = getComplianceRefs(finding.checkId);
              if (refs.length > 0) finding.complianceRefs = refs;
              const difficulty = getFixDifficulty(finding.checkId);
              if (difficulty) {
                finding.fixDifficulty = difficulty;
                finding.estimatedFixMinutes = estimateFixMinutes(difficulty);
              }
            }
            findings.push(...ws.findings);
            for (const f of ws.findings) if (f.checkId) extendedCheckIds.add(f.checkId);
          }
        } catch {
          if (extended) (extended as Record<string, unknown>).workspace = { status: "error", note: "Google Workspace posture check failed" };
        }
      }
    }

    assertNotHalted();
    await updateScanProgress(supabaseAdmin, scanId, {
      phase: "enrichment",
      checks_completed: BASE_CHECK_NAMES.concat(profile !== "safe" ? ["extended-tools"] : []),
      checks_total: totalChecks,
      current_check: "Enriching with CVSS scores, generating summary...",
      elapsed_ms: Date.now() - scanStartTime,
    });

    // The owner's triage for this site, loaded before consolidation (a
    // finding they have triaged is never folded away) and used again for
    // scoring below. Never fails the scan: no triage means a normal score.
    const triageLoad = await loadTriageIndexForTarget(supabaseAdmin, ownerId, targetUrl);
    triage = triageLoad.index;

    // Cross-tool duplicates (our checks, nuclei, ZAP, testssl reporting the
    // same issue) become one canonical finding with `corroboratedBy`, before
    // enrichment and scoring so the issue is charged once. Pure and never
    // throws; see findingConsolidation.ts.
    findings = consolidateFindings(findings, {
      isTriaged: (checkId) => Boolean(triageLoad.host && triage.get(triageLoad.host, checkId)),
    }).findings;

    // E-55: enrich CVE-backed findings with CVSS scores from NVD (best-effort)
    try { await enrichFindingsWithCvss(findings); } catch { /* never block scan completion */ }
    // CISA KEV + FIRST EPSS: is anyone actually exploiting these CVEs? Same
    // best-effort contract — absent intel means "unknown", never "safe".
    try { await enrichFindingsWithThreatIntel(findings); } catch { /* never block scan completion */ }
    // Proof of exploit: a handful of harmless re-checks mark which findings
    // reproduce. Never changes severity or the score; it only adds evidence.
    // Off for non-intrusive profiles: re-checking reflected XSS sends a payload.
    assertNotHalted();
    if (options.confirmExploits ?? !isNonIntrusiveProfile(profile)) {
      findings = await confirmExploitable(targetUrl, findings);
      // Runs after the deterministic proofs so it only sees what they couldn't prove.
      if (mayUseAi) findings = await triageIfEnabled(targetUrl, findings, { onCall: countAiCall });
    }

    // Exploitability verdict (confirmed / theoretical / unknown): a final,
    // traffic-free pass that reads the CVSS, threat-intel and proof-of-exploit
    // results above. Unconditional — a non-intrusive profile sends no proof
    // requests but can still be "theoretical" from CVE intel. A reporting and
    // prioritisation signal only; it never changes severity or the score.
    // See docs/EXPLOITABILITY-ANALYSIS-DESIGN.md §4, §6.
    applyExploitability(findings);

    // Findings the owner has marked false positive (E-64) don't count
    // towards this scan's score or its summary. They're still stored and
    // reported, flagged as triaged. Accepted and snoozed findings still count
    // — the risk exists. Never fails the scan: no triage means a normal score.
    const scoredFindings = triageLoad.host ? excludeFalsePositives(findings, triageLoad.host, triage) : findings;

    assertNotHalted();
    const written = mayUseAi ? await generateAiSummary(results, scoredFindings, countAiCall) : { summary: summariseResults(results).summary, aiWritten: false };
    summary = written.summary;
    score = scoreFromFindings(scoredFindings);

    // Exploitability (src/lib/exploitability): pure, sends nothing, so it runs
    // for every profile. It runs after the score so it can't affect it, and over
    // scoredFindings because a false positive gets no assessment. Enrichment
    // only, and never fails the scan.
    const exploitabilityHost = hostOf(targetUrl);
    let assessments: ExploitabilityAssessment[] = [];
    if (exploitabilityHost) {
      try {
        assessments = assessFindings(scoredFindings, { host: exploitabilityHost, scanProfile: profile });
        attachExploitability(findings, assessments);
      } catch (err) {
        assessments = [];
        console.error("[exploitability] assessment failed:", err instanceof Error ? err.message : "unknown error");
      }
    }

    // A run whose tools were stopped part-way (an engagement stopped, its window
    // closed: src/lib/toolHalt.ts) fails here, before anything is stored. Its
    // partial output must never reach finding lifecycle, which would read a
    // tool that was killed as "no longer found" and mark last scan's findings
    // fixed (CLAUDE.md rule 7).
    assertNotHalted();

    // One result per scan: a re-run (admin retry, stale-job recovery, or a
    // job that was somehow enqueued twice) replaces the previous result
    // rather than appending a second row. Two rows for one scan broke every
    // reader that asks for "the result" (.maybeSingle → "JSON object
    // requested, multiple (or no) rows returned"). Delete-then-insert works
    // whether or not migration 044's unique index on scan_id is applied.
    // Threat Watch (docs/THREAT-WATCH.md §5.6): what this scan saw, tested
    // against the published threats now, kept with the scan for its report.
    // Never throws and never changes findings or the score; a failure is
    // stored as "Couldn't check".
    threatWatch = await snapshotScanThreatWatch(supabaseAdmin, {
      ownerId,
      scanId,
      targetUrl,
      results: { fingerprint: results.fingerprint, webapp: results.webapp, extended } as StoredScanResults,
    });

    // Which tool and template versions this scan ran with. Absent when unknown.
    const toolchain = extended ? await readToolchain({ zapRan: (extended.zap as { status?: string } | undefined)?.status === "completed" }) : null;

    // A run held to an agreed speed limit leaves out what can't keep to it. Said
    // here and in the test's report, so it never passes for a clean result.
    const pace = currentHalt()?.pace;
    if (pace) {
      const speedLimit: SpeedLimitResult = { perSecond: pace.perSecond, engagementId: pace.engagementId, notRun: [...pace.notRun].sort() };
      extended = { ...extended, speedLimit };
      if (speedLimit.notRun.length) await saveForSure("what the speed limit left out", () => supabaseAdmin.rpc("note_speed_checks_not_run", { p_engagement_id: pace.engagementId, p_checks: speedLimit.notRun }));
    }

    const { error: clearError } = await supabaseAdmin.from("scan_results").delete().eq("scan_id", scanId);
    if (clearError) throw new Error(clearError.message);

    stored = { ...results, ...(extended ? { extended } : {}), findings, threat_watch: threatWatch, ...(written.aiWritten ? { summary_by_ai: true } : {}), ...(toolchain ? { toolchain } : {}) };
    const { error: resultsError } = await supabaseAdmin.from("scan_results").insert({
      scan_id: scanId,
      results: stored,
      summary,
      score,
    });
    if (resultsError) throw new Error(resultsError.message);

    // Both never throw, and no-op before migration 071.
    if (exploitabilityHost) {
      await persistAssessments(supabaseAdmin, scanId, ownerId, assessments);
      const kept = new Set(scoredFindings);
      const falsePositives = findings.filter((f) => !kept.has(f)).flatMap((f) => (f.checkId ? [f.checkId] : []));
      await supersedeAssessments(supabaseAdmin, ownerId, exploitabilityHost, falsePositives);
    }

    const finished = {
      status: "completed",
      completed_at: new Date().toISOString(),
      progress: {
        phase: "complete",
        checks_completed: BASE_CHECK_NAMES.concat(profile !== "safe" ? ["extended-tools"] : []),
        checks_total: totalChecks,
        current_check: null,
        elapsed_ms: Date.now() - scanStartTime,
      } satisfies ScanProgress,
    };
    // Lost, the scan would show as running until it was given up on and run again.
    await saveForSure("that the scan finished", () => supabaseAdmin.from("scans").update(finished).eq("id", scanId));
    await logAuditEvent(supabaseAdmin, {
      actorId: ownerId,
      ownerId,
      action: "scan.completed",
      resourceType: "scan",
      resourceId: scanId,
      metadata: { target_url: targetUrl, score },
    });

    // Best-effort, post-completion — syncAssetInventory() swallows its own
    // errors internally (see its header), so this can never flip a
    // completed scan back to failed.
    await syncAssetInventory(supabaseAdmin, ownerId, targetUrl, results, extended);
    // Asset register (docs/ASSET-REGISTER.md §7.1): the same hosts, best-effort, never throws.
    await registerScanHosts(supabaseAdmin, ownerId, targetUrl, results, extended);

    // Estate screenshots of the live hosts httpx found (estateScreenshots.ts).
    // Best-effort, post-completion, never touches findings or the score.
    const httpx = extended?.httpx as { status?: string; results?: HttpProbeRecord[] } | undefined;
    if (httpx?.status === "completed" && Array.isArray(httpx.results)) {
      const shots = await runEstateScreenshots(ownerId, scanId, targetUrl, httpx.results).catch((err) => ({ status: "error" as const, note: (err as Error).message }));
      if (shots.status === "error") console.warn(`[estate-screenshots] ${shots.note}`);
      else if (shots.status === "completed" && (shots.captured.length > 0 || shots.failed > 0)) console.log(`[estate-screenshots] ${shots.captured.length} captured, ${shots.failed} failed`);
    }

    // EASM: independently-sourced subdomain discovery (crt.sh), beyond what
    // this scan's own recon/subdomain enumeration found. Also swallows its
    // own errors (see its header). Rows it inserts into asset_inventory are
    // picked up by sendAttackSurfaceAlerts below, which reads pending rows by
    // exact target_url, so they are stored under the scanned URL (not just the
    // bare domain, which never matched a site scanned as https://www.<domain>).
    // DNS brute-force only runs once this scan has
    // already cleared the Tier A offensive-profile gate (contentDiscovery
    // is that profile's other active-discovery tool, so its having run is
    // the signal this scan is authorized for it).
    const domain = monitoredDomain(new URL(targetUrl).hostname);
    if (domain) {
      await runEasmDiscovery(supabaseAdmin, ownerId, domain, {
        bruteForce: (extended?.contentDiscovery as { status?: string } | undefined)?.status === "completed",
        targetUrl,
      });
    }
  } catch (err) {
    if (!options.leaveFailureToCaller) {
      await supabaseAdmin
        .from("scans")
        .update({ status: "failed", error_detail: (err as Error)?.message?.slice(0, 2000) ?? "unknown error" })
        .eq("id", scanId)
        .then(
          () => {},
          () => {}
        );
    }
    await logAuditEvent(supabaseAdmin, {
      actorId: ownerId,
      ownerId,
      action: "scan.failed",
      resourceType: "scan",
      resourceId: scanId,
      metadata: { target_url: targetUrl, error: (err as Error).message },
    });
    return { ok: false, error: (err as Error).message };
  }

  // Phase 1.5: build the report. The scan already succeeded and is already
  // recorded as 'completed' above, so a failure here (e.g. a transient
  // Supabase error while looking up the previous scan to diff against) must
  // not flip that back to 'failed' — it just means the report comes back
  // without new/fixed-finding comparison, same as a genuine first-ever scan.
  const completedAt = new Date().toISOString();
  const scanRow = { id: scanId, owner: ownerId, target_url: targetUrl, status: "completed", created_at: completedAt };
  // All of what was stored, not only the findings: which checks ran is what
  // tells a fix from a check that failed this time.
  const resultRow = { results: stored, summary, score, created_at: completedAt };
  let report: ScanReport;
  try {
    const previous = await findPreviousFindings(supabaseAdmin, ownerId, scanId, targetUrl, completedAt);
    report = buildScanReport(scanRow, resultRow, previous, triage);
  } catch (err) {
    console.error(`[scanExecution] could not look up previous scan for diffing (scan ${scanId}):`, (err as Error).message);
    report = buildScanReport(scanRow, resultRow, null, triage);
  }

  // Phase 1.75: finding lifecycle (first seen / resolved per site) and the
  // remediation-SLA alerts built on it. Both never throw and no-op before
  // migration 043; kept out of Phase 2's try so a notification failure can't
  // skip the bookkeeping.
  const opened = new Set<string>();
  const syncedHost = await syncFindingLifecycle(supabaseAdmin, {
    opened,
    ownerId,
    scanId,
    targetUrl,
    scanAt: completedAt,
    findings,
    extendedCheckIds,
    extended,
    baseResults,
  });
  if (syncedHost) await sendSlaAlerts(supabaseAdmin, ownerId, syncedHost);

  // Phase 2: notifications. dispatchScanCompletedWebhooks and the Slack
  // alert both already swallow their own errors internally, but wrapping
  // the whole phase keeps it that way even if that ever changes.
  try {
    await dispatchScanCompletedWebhooks(supabaseAdmin, ownerId, report);
    await queueNewFindings(supabaseAdmin, ownerId, report, syncedHost ? opened : null);
    await sendChangeAlertIfDue(supabaseAdmin, ownerId, report, findings);
    await sendCriticalAlertEmail(supabaseAdmin, ownerId, report);
    await pushNewCriticals(supabaseAdmin, ownerId, report);
    await sendScanCompletionEmail(supabaseAdmin, ownerId, report);
    // Opt-in and off by default — no-ops entirely unless the owner enabled
    // auto-close on their Jira/Linear integration.
    await autoCloseFixedFindingTickets(supabaseAdmin, ownerId, report, canDetectFromResults(stored));
    // E-54: page on-call via PagerDuty/Opsgenie for new critical findings,
    // and resolve those incidents/alerts once a later scan confirms fixed.
    await triggerOncallAlerts(supabaseAdmin, ownerId, report);
    await resolveOncallAlerts(supabaseAdmin, ownerId, report);
    await forwardToSiem(supabaseAdmin, ownerId, {
      eventType: "scan.completed",
      timestamp: new Date().toISOString(),
      actorId: ownerId,
      resourceType: "scan",
      resourceId: scanId,
      severity: score !== undefined && score < 50 ? "high" : "info",
      metadata: { targetUrl, score, findingsCount: findings.length },
    });
    // New hostnames and DNS changes since the previous scan; reads
    // what syncAssetInventory recorded in Phase 1. Never throws, and last, so
    // its DNS lookups can't hold up the alerts above.
    await sendAttackSurfaceAlerts(supabaseAdmin, ownerId, scanId, targetUrl, baseResults?.recon as ReconResult | undefined);
    // A port, software, certificate issuer or network none of the site's recent scans saw. Never throws.
    await sendServiceChangeAlerts(supabaseAdmin, ownerId, scanId, targetUrl, { ...(baseResults as ScanEvidence | undefined), ips: (baseResults?.recon as { ips?: string[] } | undefined)?.ips, networkExposure: extended?.networkExposure as ScanEvidence["networkExposure"] });
    // Much slower than usual, two scans in a row. Never throws.
    await sendSlowSiteAlert(supabaseAdmin, ownerId, scanId, targetUrl, (baseResults?.playwright as { siteHealth?: SiteHealth } | undefined)?.siteHealth);
    // Lookalike-domain / phishing monitoring: mostly a no-op (it only runs a
    // full candidate sweep once every SWEEP_INTERVAL_DAYS per domain), so it
    // costs nothing on the scans in between. Never throws.
    await sendLookalikeDomainAlerts(supabaseAdmin, ownerId, targetUrl);
  } catch (err) {
    console.error(`[scanExecution] post-completion notifications failed for scan ${scanId}:`, (err as Error).message);
  }

  return { ok: true, score, summary, report };
}

/**
 * Slack/Teams "change alert" — fires only when this scan found something new
 * compared to the last one, so nightly monitoring doesn't spam a channel
 * with an identical "all clear" message every night. Gated to Pro/Agency
 * plans, matching what the services page advertises ("Slack alerts on score
 * change (Pro/Agency plan)"). Slack and Teams are independent — a customer
 * with both webhooks configured gets both, and either can be set without
 * the other.
 *
 * Admins bypass the plan/subscription-status gate — same `users.is_admin`
 * precedent as freeTier.ts's isFreeTierExhausted() and ownership.ts's
 * isDomainVerified(). This was the one plan-gated path in the scan pipeline
 * that hadn't picked up that convention: an admin account (which may have
 * no subscriptions row at all, since admin access doesn't require a paid
 * plan) would otherwise silently never get a change alert, same as a real
 * Basic customer, unlike every other admin-exempt gate in this codebase.
 */
async function sendChangeAlertIfDue(
  supabaseAdmin: SupabaseClient,
  ownerId: string,
  report: ScanReport,
  findings: { severity: string }[]
): Promise<void> {
  if (!report.new_finding_count) return; // null (no previous scan) or 0 — nothing changed

  const [{ data: sub, error: subError }, { data: user, error: userError }] = await Promise.all([
    supabaseAdmin.from("subscriptions").select("plan, status, slack_webhook_url, ms_teams_webhook_url").eq("owner", ownerId).maybeSingle(),
    supabaseAdmin.from("users").select("is_admin").eq("id", ownerId).maybeSingle(),
  ]);

  if (subError || userError) {
    console.error(`[scanExecution] change alert not sent for scan ${report.scan_id}: the plan could not be read (${(subError ?? userError)?.message})`);
    return;
  }
  if (!sub) return; // nothing to send to, admin or not
  const isAdmin = Boolean(user?.is_admin);
  if (!isAdmin) {
    if (sub.status !== "active") return;
    if (!planIncludes(sub.plan, "pro")) return;
  }
  if (!sub.slack_webhook_url && !sub.ms_teams_webhook_url) return;

  const criticalCount = findings.filter((f) => f.severity === "critical").length;
  const highCount = findings.filter((f) => f.severity === "high").length;

  const alertPayload = {
    scanId: report.scan_id,
    targetUrl: report.target_url,
    score: report.score ?? 0,
    findingsCount: findings.length,
    criticalCount,
    highCount,
    newFindingsCount: report.new_finding_count,
    fixedFindingsCount: report.fixed_finding_count ?? 0,
    dashboardUrl: process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk",
  };

  // Nothing else sends this one again, so what isn't accepted is always kept.
  const post = (channel: ChatChannel, send: () => Promise<void>, message: () => object) =>
    sendTracked(supabaseAdmin, ownerId, channel, send, { triedAgain: true }).catch(async (err) => {
      console.error(`[scanExecution] ${channel} change alert failed:`, (err as Error).message);
      await keepChatAlert(supabaseAdmin, ownerId, channel, message());
    });
  if (sub.slack_webhook_url) await post("slack", () => sendSlackAlert(sub.slack_webhook_url, alertPayload), () => slackAlertMessage(alertPayload));
  if (sub.ms_teams_webhook_url) await post("teams", () => sendTeamsAlert(sub.ms_teams_webhook_url, alertPayload), () => teamsAlertMessage(alertPayload));
}
