// Hebrides Cyber Security Scan — GitHub Action entry point.
//
// Deliberately dependency-free: no @actions/core, no @actions/github, no
// npm install step, no node_modules to commit. Just the GitHub Actions
// runner's documented raw protocol (INPUT_* env vars, ::error::/::notice::
// workflow commands, appending to $GITHUB_OUTPUT/$GITHUB_STEP_SUMMARY) and
// Node's built-in fetch. A small action doing one HTTP call doesn't
// justify the dependency surface, and this way there's nothing to `npm ci`
// before the action can run.
const fs = require("node:fs");
const { execFileSync } = require("node:child_process");

const SEVERITY_RANK = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

// The live service. Must stay on a domain we own: the API key is sent here as a
// Bearer token (and lockfiles in dependencies mode). This used to default to
// hebridescyber.com, which was never registered, so every default run failed
// and anyone registering it would have received customers' keys.
const DEFAULT_API_BASE_URL = "https://www.hebridescyber.co.uk";

/**
 * Has the owner triaged this finding — accepted the risk (or authorised it),
 * marked it a false positive, or snoozed it — with that decision still in
 * effect? The API only reports triage that's active, but the expiry is
 * checked here too so a report fetched just before a snooze ends can't wave
 * a finding through after it.
 */
function isTriaged(finding, now = Date.now()) {
  const triage = finding && finding.triage;
  if (!triage || typeof triage !== "object" || !triage.state) return false;
  if (triage.expires_at === null || triage.expires_at === undefined) return true;
  const expires = Date.parse(triage.expires_at);
  return !Number.isNaN(expires) && expires > now;
}

/**
 * The findings that decide pass/fail: new since the previous scan, at or
 * above the threshold, and not triaged by the owner.
 */
function blockingFindings(findings, failOn, now = Date.now()) {
  if (failOn === "none") return [];
  const threshold = SEVERITY_RANK[failOn];
  return (findings || []).filter(
    (f) => f.status === "new" && (SEVERITY_RANK[f.severity] ?? 0) >= threshold && !isTriaged(f, now)
  );
}

// GitHub's documented input->env-var conversion: upper-case, spaces become
// underscores, hyphens are left as literal hyphens (not valid in a shell
// variable name, but perfectly fine as a JS object key via bracket access —
// this is exactly what @actions/core's getInput() hides from you).
function getInput(name, { required = false, defaultValue = "" } = {}) {
  const key = `INPUT_${name.toUpperCase().replace(/ /g, "_")}`;
  const value = (process.env[key] ?? "").trim();
  if (!value) {
    if (required) fail(`Input required and not supplied: ${name}`);
    return defaultValue;
  }
  return value;
}

function appendToFile(envVarName, line) {
  const path = process.env[envVarName];
  if (!path) return; // not running under a real Actions runner (e.g. local test)
  fs.appendFileSync(path, line.endsWith("\n") ? line : `${line}\n`);
}

function setOutput(name, value) {
  appendToFile("GITHUB_OUTPUT", `${name}=${value}`);
}

/** Text inside a workflow command, escaped the way GitHub documents, so it stays on one line. */
const commandText = (text) => String(text).replace(/%/g, "%25").replace(/\r/g, "%0D").replace(/\n/g, "%0A");

function notice(message) {
  console.log(`::notice::${commandText(message)}`);
}

function warning(message, title) {
  console.log(`::warning${title ? ` title=${title}` : ""}::${commandText(message)}`);
}

// Why the step ended, the same exit codes as public/ci/hebrides-scan.sh:
//   findings  1: we checked, and something new is at or above fail-on
//   settings  2: we couldn't check until something is put right (the key, the
//                target, the workflow)
//   service   2: we couldn't check because the service, the connection or the
//                scan itself went wrong. `on-error: warn` lets the build go on.
const ENDINGS = {
  findings: { code: 1, result: "findings", title: "Hebrides Cyber: new findings" },
  settings: { code: 2, result: "error", title: "Hebrides Cyber: check the settings" },
  service: { code: 2, result: "error", title: "Hebrides Cyber: could not check" },
};

function fail(message, why = "settings") {
  const { code, result, title } = ENDINGS[why];
  setOutput("result", result);
  const text = why === "service" ? `${message.replace(/[.!?]?$/, ".")} This is a problem with the check, not something found in your site or code.` : message;
  if (why === "service" && getInput("on-error", { defaultValue: "fail" }).toLowerCase() === "warn") {
    warning(`${text} Nothing was checked; the build goes on because on-error is warn.`, title);
    process.exitCode = 0;
  } else {
    console.log(`::error title=${title}::${commandText(text)}`);
    process.exitCode = code;
  }
  throw new ActionFailure(message);
}

/** A refusal that asking again won't change (a wrong key, an unverified site) is the settings; anything else is the service. */
const mayPass = (status) => status === null || status < 400 || status === 429 || status >= 500;
const whyRefused = (status) => (mayPass(status) ? "service" : "settings");
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const REQUEST_TRIES = 3;

/**
 * A request to our API, tried again quickly when the connection drops or the
 * server is having trouble. Returns { status, body }, or stops the step.
 *
 * Not after a timeout: a scan could have been queued and finished by then, and
 * a second one would find nothing new and pass. A quick retry is safe, because
 * the API answers it with the scan already in progress.
 */
async function askApi(what, url, options, timeoutMs) {
  let status = null;
  let problem = "";
  for (let i = 1; i <= REQUEST_TRIES; i++) {
    let timedOut = false;
    try {
      const res = await fetchWithTimeout(url, options, timeoutMs);
      status = res.status;
      const body = await res.json().catch(() => null);
      if (res.ok && body) return body;
      problem = `${what} (HTTP ${status}): ${body?.error ?? "no response body"}`;
    } catch (err) {
      status = null;
      timedOut = err.name === "AbortError";
      problem = `Could not reach the Hebrides Cyber API: ${timedOut ? "no answer in time" : err.message}`;
    }
    if (timedOut || !mayPass(status)) break;
    if (i < REQUEST_TRIES) await sleep(POLL_INTERVAL_MS);
  }
  return fail(problem, whyRefused(status));
}

class ActionFailure extends Error {}

/**
 * fetch() with a timeout that can't keep the process alive. AbortSignal.
 * timeout()'s internal timer isn't unref'd, so a long timeout (this one is
 * generous on purpose — a full scan can genuinely take a while) leaves Node
 * waiting on that timer even after the request has already finished,
 * instead of exiting the moment the action's work is done.
 */
function fetchWithTimeout(url, options, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  timer.unref?.();
  return fetch(url, { ...options, signal: controller.signal }).finally(() => clearTimeout(timer));
}

const POLL_INTERVAL_MS = 5_000;
const POLL_BUDGET_MS = 9 * 60 * 1000; // overall ceiling for the polling phase
// About a minute of status checks going wrong, one after another, before giving up.
const MAX_FAILED_CHECKS = 12;

/**
 * POST /api/v1/scans queues the scan and returns almost immediately
 * (202 { scan_id, status: "queued" }) rather than the finished report — see
 * that route's header comment for why a synchronous "run the whole check
 * suite inline" design isn't safe on the platform it deploys to. Poll
 * GET /api/v1/scans/{id} (already returns a pending shape with `status`
 * before results exist — no server-side change was needed for this) until
 * status is "completed" or "failed".
 *
 * A lost connection, a server error, "too many requests" or an answer that
 * isn't JSON says nothing about the scan, so it is asked again: one of those
 * must not fail a build. Any other refusal won't change, so it fails at once.
 */
async function pollUntilDone(apiBaseUrl, apiKey, scanId) {
  const deadline = Date.now() + POLL_BUDGET_MS;
  let failedChecks = 0;
  while (Date.now() < deadline) {
    let res = null;
    let body = null;
    let problem;
    try {
      res = await fetchWithTimeout(
        `${apiBaseUrl}/api/v1/scans/${scanId}`,
        { headers: { Authorization: `Bearer ${apiKey}` } },
        15_000
      );
      body = await res.json().catch(() => null);
      problem = `(HTTP ${res.status}): ${body?.error ?? "no response body"}`;
    } catch (err) {
      problem = `: ${err.message}`;
    }
    if (res?.ok && body) {
      failedChecks = 0;
      if (body.status === "completed") return body;
      if (body.status === "failed") {
        fail(`Scan failed while running (scan ${scanId}).`, "service");
      }
    } else {
      failedChecks++;
      const status = res ? res.status : null;
      if (!mayPass(status) || failedChecks >= MAX_FAILED_CHECKS) fail(`Could not check scan status ${problem}`, whyRefused(status));
    }
    await sleep(POLL_INTERVAL_MS);
  }
  return fail(`Scan ${scanId} did not complete within ${Math.round(POLL_BUDGET_MS / 60000)} minutes.`, "service");
}

// ---- Dependency check (mode: dependencies) ---------------------------------------
//
// On a pull request: read each changed lockfile on the base and the head,
// send both to POST /api/v1/dependency-diff, and report only the vulnerable
// packages the PR introduces. Needs `actions/checkout` with `fetch-depth: 0`
// (git has to see the base commit). No GitHub App: the comment is posted with
// the workflow's own GITHUB_TOKEN.

const COMMENT_MARKER = "<!-- hebrides-cyber-dependency-check -->";

// Lockfile name -> the manifest that lets its parser tell direct from
// transitive packages. Mirrors LOCKFILES in src/lib/scanners/dependencyLockfiles.ts.
const LOCKFILE_COMPANIONS = {
  "npm-shrinkwrap.json": "package.json",
  "package-lock.json": "package.json",
  "pnpm-lock.yaml": null,
  "yarn.lock": "package.json",
  "poetry.lock": "pyproject.toml",
  "Pipfile.lock": null,
  "composer.lock": "composer.json",
  "go.sum": "go.mod",
  "gradle.lockfile": null,
  "Gemfile.lock": null,
  "Cargo.lock": null,
  "packages.lock.json": null,
};

const baseName = (p) => String(p).split("/").pop();
const dirName = (p) => (String(p).includes("/") ? String(p).slice(0, String(p).lastIndexOf("/") + 1) : "");

/** The supported lockfiles among changed paths (monorepos have several). */
function lockfilesIn(changedPaths) {
  return (changedPaths || []).filter((p) => Object.prototype.hasOwnProperty.call(LOCKFILE_COMPANIONS, baseName(p)) && !String(p).includes("node_modules/"));
}

/** Introduced vulnerable packages at or above the threshold. */
function blockingVulnerabilities(vulnerabilities, failOn) {
  if (failOn === "none") return [];
  const threshold = SEVERITY_RANK[failOn];
  return (vulnerabilities || []).filter((v) => (SEVERITY_RANK[v.severity] ?? 0) >= threshold);
}

const mdEscape = (text) => String(text).replace(/[|\\`*_<>]/g, (c) => `\\${c}`);

/** The PR comment: the introduced vulnerable packages and what to do about each. */
function buildDependencyComment(result, failOn) {
  const vulns = result.vulnerabilities || [];
  const blocking = new Set(blockingVulnerabilities(vulns, failOn));
  const lines = [COMMENT_MARKER, "### Hebrides Cyber — dependency check", ""];

  if (vulns.length === 0 && result.complete) {
    lines.push(`No known-vulnerable packages introduced by this pull request (${result.packages_added} package${result.packages_added === 1 ? "" : "s"} added).`);
  } else if (vulns.length > 0) {
    lines.push(`This pull request introduces **${vulns.length}** known-vulnerable package${vulns.length === 1 ? "" : "s"}${blocking.size ? ` — ${blocking.size} at or above \`${failOn}\`` : ""}.`, "");
    lines.push("| Severity | Package | Advisories | Fixed in | Introduced via |", "|---|---|---|---|---|");
    for (const v of vulns) {
      const ids = v.advisories.map((a) => (a.cve_ids[0] || a.id)).slice(0, 4).join(", ");
      const via = v.direct ? "direct dependency" : v.introduced_via && v.introduced_via.length ? v.introduced_via.join(" → ") : "transitive";
      lines.push(`| ${v.severity}${blocking.has(v) ? " ⛔" : ""} | \`${mdEscape(v.name)}@${mdEscape(v.version)}\`${v.dev ? " (dev)" : ""} | ${mdEscape(ids)} | ${v.fixed_version ? `\`${mdEscape(v.fixed_version)}\`` : "no fix named"} | ${mdEscape(via)} |`);
    }
  }
  if (!result.complete) {
    lines.push("", "**Not everything could be checked:** " + (result.notes || []).join(" "));
    for (const f of result.files || []) if (f.status === "error") lines.push(`- ${f.error}`);
  }
  return lines.join("\n");
}

function git(args) {
  return execFileSync("git", args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"] });
}

/** File content at a commit, or null if it doesn't exist there. */
function gitShow(commit, path) {
  try {
    return git(["show", `${commit}:${path}`]);
  } catch {
    return null;
  }
}

/** Text from a scanned site, safe inside a comment: no formatting, no line breaks, and nobody gets mentioned. */
const cell = (text) => mdEscape(text).replace(/\s+/g, " ").replace(/@/g, "@\u200b");

/** One comment per target, so a workflow that scans two sites keeps both. */
const scanMarker = (targetUrl) => `<!-- hebrides-cyber-scan:${encodeURIComponent(targetUrl).replace(/-/g, "%2D")} -->`;
const MAX_COMMENT_FINDINGS = 25;

/** The PR comment for a scan: the score, and only what is new since the scan before. */
function buildScanComment(scan, { targetUrl, reportUrl, failOn }) {
  const lines = [scanMarker(targetUrl), "### Hebrides Cyber — security scan", ""];
  const summary = `Score **${scan.score ?? "?"}/100** for ${cell(targetUrl)}. [Full report](${reportUrl})`;
  if (!scan.compared_to_previous_scan) {
    lines.push(summary, "", "This was the first scan, so there is nothing to compare it with yet.");
    return lines.join("\n");
  }
  const found = (scan.findings || []).filter((f) => f.status === "new").sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0));
  lines.push(summary, "");
  if (found.length === 0) {
    lines.push("Nothing new since the previous scan.");
    return lines.join("\n");
  }
  const blocking = new Set(blockingFindings(found, failOn));
  lines.push(`**${found.length}** new finding${found.length === 1 ? "" : "s"} since the previous scan${blocking.size ? `, ${blocking.size} at or above \`${failOn}\`` : ""}.`, "", "| Severity | Finding |", "|---|---|");
  for (const f of found.slice(0, MAX_COMMENT_FINDINGS)) lines.push(`| ${cell(f.severity)}${blocking.has(f) ? " ⛔" : ""} | ${cell(f.title)}${isTriaged(f) ? ` (triaged: ${cell(f.triage.state)})` : ""} |`);
  if (found.length > MAX_COMMENT_FINDINGS) lines.push("", `And ${found.length - MAX_COMMENT_FINDINGS} more in the full report.`);
  return lines.join("\n");
}

/** The pull request this run is for, or null. */
function pullRequest() {
  const eventPath = process.env.GITHUB_EVENT_PATH;
  const event = eventPath && fs.existsSync(eventPath) ? JSON.parse(fs.readFileSync(eventPath, "utf8")) : null;
  return (event && event.pull_request) || null;
}

/** Posts or updates our comment. Never decides pass or fail: pull requests from forks get a read-only token. */
async function commentOnPullRequest(token, pr, body, marker) {
  const repo = process.env.GITHUB_REPOSITORY;
  if (!token || !repo || !pr) return;
  try {
    await upsertPullRequestComment(token, repo, pr.number, body, process.env.GITHUB_API_URL || "https://api.github.com", marker);
  } catch (err) {
    warning(`Couldn't post the pull-request comment: ${err.message}. The result is in the job summary.`);
  }
}

/** Writes every finding for GitHub's code scanning. A reporting extra: failing to only warns. */
async function writeSarif(file, apiBaseUrl, apiKey, scanId) {
  try {
    const res = await fetchWithTimeout(`${apiBaseUrl}/api/v1/scans/${scanId}/export?format=sarif`, { headers: { Authorization: `Bearer ${apiKey}` } }, 30_000);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    fs.writeFileSync(file, await res.text());
    console.log(`SARIF report written to ${file}`);
  } catch (err) {
    warning(`Couldn't write the SARIF report: ${err.message}. The scan result is unaffected.`);
  }
}

async function upsertPullRequestComment(token, repo, number, body, apiUrl, marker) {
  const headers = { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "Content-Type": "application/json" };
  const base = `${apiUrl}/repos/${repo}/issues`;
  // Page through the comments: on a busy PR our earlier comment may not be on the first page.
  let existing;
  for (let page = 1; page <= 10 && !existing; page++) {
    const list = await fetchWithTimeout(`${base}/${number}/comments?per_page=100&page=${page}`, { headers }, 15_000);
    if (!list.ok) throw new Error(`could not list comments (HTTP ${list.status})`);
    const comments = await list.json();
    existing = comments.find((c) => typeof c.body === "string" && c.body.includes(marker));
    if (comments.length < 100) break;
  }
  const res = existing
    ? await fetchWithTimeout(`${base}/comments/${existing.id}`, { method: "PATCH", headers, body: JSON.stringify({ body }) }, 15_000)
    : await fetchWithTimeout(`${base}/${number}/comments`, { method: "POST", headers, body: JSON.stringify({ body }) }, 15_000);
  if (!res.ok) throw new Error(`could not post the comment (HTTP ${res.status})`);
}

async function runDependencies() {
  const apiKey = getInput("api-key", { required: true });
  const failOn = getInput("fail-on", { defaultValue: "high" }).toLowerCase();
  const apiBaseUrl = getInput("api-base-url", { defaultValue: DEFAULT_API_BASE_URL }).replace(/\/$/, "");
  const githubToken = getInput("github-token");
  if (failOn !== "none" && !(failOn in SEVERITY_RANK)) {
    fail(`fail-on must be one of critical, high, medium, low, none — got "${failOn}"`);
    return;
  }

  const pr = pullRequest();
  if (!pr) {
    setOutput("result", "passed");
    notice("mode: dependencies only runs on pull_request events — nothing to check.");
    return;
  }

  let changed;
  let mergeBase;
  try {
    mergeBase = git(["merge-base", pr.base.sha, pr.head.sha]).trim();
    changed = git(["diff", "--name-only", "--no-renames", mergeBase, pr.head.sha]).split("\n").filter(Boolean);
  } catch (err) {
    fail(`Could not compare the pull request's commits (${String(err.message).split("\n")[0]}). Use actions/checkout with fetch-depth: 0.`);
    return;
  }

  const lockfiles = lockfilesIn(changed);
  if (lockfiles.length === 0) {
    notice("No lockfile changed in this pull request.");
    setOutput("new-vulnerable-packages", "0");
    setOutput("result", "passed");
    return;
  }

  const files = lockfiles.slice(0, 20).map((path) => {
    const companion = LOCKFILE_COMPANIONS[baseName(path)];
    const companionPath = companion ? `${dirName(path)}${companion}` : null;
    return {
      name: path,
      base: gitShow(mergeBase, path),
      head: gitShow(pr.head.sha, path),
      base_companion: companionPath ? gitShow(mergeBase, companionPath) : null,
      head_companion: companionPath ? gitShow(pr.head.sha, companionPath) : null,
    };
  });
  if (lockfiles.length > files.length) warning(`${lockfiles.length} lockfiles changed; only the first ${files.length} were checked.`);

  console.log(`Checking ${files.length} changed lockfile(s): ${files.map((f) => f.name).join(", ")}`);

  const result = await askApi(
    "Dependency check failed",
    `${apiBaseUrl}/api/v1/dependency-diff`,
    { method: "POST", headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" }, body: JSON.stringify({ files }) },
    120_000
  );

  const vulns = result.vulnerabilities || [];
  setOutput("new-vulnerable-packages", String(vulns.length));
  const comment = buildDependencyComment(result, failOn);
  appendToFile("GITHUB_STEP_SUMMARY", comment.replace(COMMENT_MARKER, ""));
  await commentOnPullRequest(githubToken, pr, comment, COMMENT_MARKER);

  for (const v of vulns) warning(`[${v.severity}] ${v.name}@${v.version} — ${v.advisories.map((a) => a.cve_ids[0] || a.id).join(", ")}${v.fixed_version ? ` (fixed in ${v.fixed_version})` : ""}`);

  const blocking = blockingVulnerabilities(vulns, failOn);
  if (blocking.length > 0) {
    fail(`${blocking.length} newly introduced vulnerable package(s) at or above "${failOn}" severity.`, "findings");
    return;
  }
  if (!result.complete && failOn !== "none") {
    // Often a lockfile that can't be read, so on-error doesn't wave it through.
    fail(`The dependency check couldn't cover everything (${(result.notes || []).join(" ")}) — not passing it as clean.`);
    return;
  }
  setOutput("result", "passed");
  notice(vulns.length === 0 ? "No known-vulnerable packages introduced." : `${vulns.length} vulnerable package(s) introduced, none at or above "${failOn}".`);
}

// ---- Parts list (mode: parts-list) ----------------------------------------------
//
// Sends the build's SBOM to POST /api/v1/software-lists, so the list in Threat
// Watch is always the version shipped. Without fail-on it only ever warns. With
// it, a list we couldn't check doesn't pass, unless on-error says to go on.

const PARTS_LIST_FAIL_ON = ["critical", "high", "medium", "low", "exploited", "none"];
const MAX_PARTS_LIST_BYTES = 10 * 1024 * 1024;
const MAX_PARTS_SHOWN = 10;

/** Text from a file or an answer, kept on its line. */
const oneLine = (text) => String(text).replace(/[\r\n]+/g, " ");

/** Why an answer should fail the step, or null. Counts that aren't known never do. */
function partsListProblem(flaws, failOn) {
  if (!flaws || failOn === "none") return null;
  if (failOn === "exploited") return flaws.exploited > 0 ? `${flaws.exploited} known flaw(s) used in real attacks.` : null;
  const count = ["critical", "high", "medium", "low"].filter((s) => SEVERITY_RANK[s] >= SEVERITY_RANK[failOn]).reduce((sum, s) => sum + (flaws[s] || 0), 0);
  return count > 0 ? `${count} known flaw(s) at or above "${failOn}" severity.` : null;
}

async function runPartsList() {
  const apiKey = getInput("api-key", { required: true });
  const file = getInput("parts-list-file", { required: true });
  const name = getInput("parts-list-name", { required: true });
  const failOn = getInput("fail-on", { defaultValue: "none" }).toLowerCase();
  const apiBaseUrl = getInput("api-base-url", { defaultValue: DEFAULT_API_BASE_URL }).replace(/\/$/, "");
  if (!PARTS_LIST_FAIL_ON.includes(failOn)) {
    fail(`fail-on must be one of ${PARTS_LIST_FAIL_ON.join(", ")} in mode: parts-list — got "${oneLine(failOn)}"`);
    return;
  }
  const couldNot = (message, why) => {
    if (failOn !== "none") fail(message, why);
    setOutput("result", "error");
    warning(message);
  };
  // The list wasn't sent, for a reason that trying again won't change.
  const notSent = (why) => couldNot(`The parts list was not sent. ${oneLine(why)}`, "settings");
  const unavailable = (why) => couldNot(`The parts list could not be checked, so nothing is known about its flaws. ${oneLine(why)}`, "service");

  let sbom;
  let badFile = "";
  try {
    if (fs.statSync(file).size > MAX_PARTS_LIST_BYTES) badFile = `${file} is larger than 10 MB.`;
    else sbom = JSON.parse(fs.readFileSync(file, "utf8").replace(/^\uFEFF/, ""));
  } catch (err) {
    badFile = err instanceof SyntaxError ? `${file} isn't JSON. Export it as CycloneDX or SPDX 2 in JSON.` : `Could not read ${file} (${err.code || "unknown error"}).`;
  }
  if (badFile) return notSent(badFile);

  let res;
  let body;
  try {
    res = await fetchWithTimeout(
      `${apiBaseUrl}/api/v1/software-lists`,
      { method: "POST", headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" }, body: JSON.stringify({ name, sbom }) },
      120_000
    );
    body = await res.json().catch(() => null);
  } catch (err) {
    return unavailable(`Could not reach the Hebrides Cyber API: ${String(err.message).split(apiKey).join("***")}`);
  }
  if (!res.ok) {
    const why = `HTTP ${res.status}: ${(body && body.error) || "no reason given"}`;
    return mayPass(res.status) ? unavailable(why) : notSent(why);
  }
  const list = body && body.list;
  if (!list || !list.parts) return unavailable("The answer couldn't be read.");
  if (list.status !== "checked" || !list.flaws) return unavailable(`"${list.name}" was saved, but the lookup failed. We try again within a day.`);

  const { parts, flaws } = list;
  const exploited = flaws.exploited === null ? "unknown" : flaws.exploited;
  const reportUrl = `${apiBaseUrl}/dashboard/threats/software`;
  setOutput("known-flaws", flaws.total);
  setOutput("exploited-flaws", flaws.exploited ?? "");
  setOutput("parts-not-checked", parts.couldnt_check);
  setOutput("report-url", reportUrl);

  const lines = [
    `${list.name}: ${flaws.total} known flaw(s) in ${parts.checked} part(s) checked.`,
    `Critical ${flaws.critical}, high ${flaws.high}, medium ${flaws.medium}, low ${flaws.low}, severity unknown ${flaws.unknown_severity}. Used in real attacks: ${exploited}.`,
    `Parts we couldn't check: ${parts.couldnt_check}.`,
  ].map(oneLine);
  const affected = list.affected || [];
  const shown = affected.slice(0, MAX_PARTS_SHOWN).map((a) => oneLine(`${a.name} ${a.version}: ${a.flaws.slice(0, 4).map((f) => f.cve_ids[0] || f.id).join(", ")}${a.fixed_version ? ` (fixed in ${a.fixed_version})` : ""}`));
  const more = affected.length > shown.length ? [`and ${affected.length - shown.length} more part(s)`] : [];
  for (const line of [...lines, ...[...shown, ...more].map((l) => `- ${l}`), reportUrl]) console.log(line);
  // Names in the list are someone else's text: no links or formatting from them.
  const md = (l) => l.replace(/[[\]|\\`*_<>]/g, (c) => `\\${c}`);
  appendToFile("GITHUB_STEP_SUMMARY", ["### Hebrides Cyber: software parts list", "", ...lines.map((l) => `${md(l)}  `), "", ...[...shown, ...more].map((l) => `- ${md(l)}`), "", `[See the list](${reportUrl})`].join("\n"));

  if (parts.couldnt_check > 0) warning(`${parts.couldnt_check} part(s) couldn't be checked, so nothing is known about them.`);
  if (flaws.exploited === null) {
    const unknown = "The list of flaws used in attacks couldn't be read, so none could be marked as exploited.";
    if (failOn === "exploited") fail(unknown, "service");
    warning(unknown);
  }
  if (flaws.unknown_severity > 0 && failOn !== "none" && failOn !== "exploited") warning(`${flaws.unknown_severity} flaw(s) have no known severity, so fail-on can't count them.`);
  const problem = partsListProblem(flaws, failOn);
  if (problem) fail(problem, "findings");
  setOutput("result", "passed");
}

async function runScan() {
  const apiKey = getInput("api-key", { required: true });
  const targetUrl = getInput("target-url", { required: true });
  const githubToken = getInput("github-token");
  const sarifFile = getInput("sarif-file");
  const failOn = getInput("fail-on", { defaultValue: "high" }).toLowerCase();
  const apiBaseUrl = getInput("api-base-url", { defaultValue: DEFAULT_API_BASE_URL }).replace(/\/$/, "");

  if (failOn !== "none" && !(failOn in SEVERITY_RANK)) {
    fail(`fail-on must be one of critical, high, medium, low, none — got "${failOn}"`);
    return;
  }

  console.log(`Scanning ${targetUrl}...`);

  const queued = await askApi(
    "Could not start the scan",
    `${apiBaseUrl}/api/v1/scans`,
    {
      method: "POST",
      headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({ target_url: targetUrl }),
    },
    // Just an enqueue now — should return almost instantly.
    30_000
  );

  console.log(`Queued (scan ${queued.scan_id}) — polling for completion...`);
  const body = await pollUntilDone(apiBaseUrl, apiKey, queued.scan_id);

  const {
    score,
    scan_id: scanId,
    compared_to_previous_scan: compared,
    new_finding_count: newFindingCount,
    findings = [],
  } = body;

  setOutput("score", score ?? "");
  setOutput("compared-to-previous-scan", String(Boolean(compared)));
  setOutput("new-finding-count", newFindingCount ?? "");
  const reportUrl = `${apiBaseUrl}/dashboard/scans/${scanId}`;
  setOutput("report-url", reportUrl);

  console.log(`Security score: ${score}/100`);

  const comment = buildScanComment(body, { targetUrl, reportUrl, failOn });
  appendToFile("GITHUB_STEP_SUMMARY", comment.replace(scanMarker(targetUrl), ""));
  await commentOnPullRequest(githubToken, pullRequest(), comment, scanMarker(targetUrl));
  if (sarifFile) await writeSarif(sarifFile, apiBaseUrl, apiKey, scanId);

  if (!compared) {
    setOutput("result", "passed");
    notice("First scan of this target — no baseline to compare against yet. Nothing to gate on.");
    return;
  }

  const newFindings = findings.filter((f) => f.status === "new");
  for (const f of newFindings) {
    if (isTriaged(f)) notice(`NEW [${f.severity}] ${f.title} — triaged (${f.triage.state}), not counted`);
    else warning(`NEW [${f.severity}] ${f.title}`);
  }

  if (failOn === "none") {
    setOutput("result", "passed");
    notice(`${newFindings.length} new finding(s) since the last scan — not failing (fail-on: none).`);
    return;
  }

  const blocking = blockingFindings(findings, failOn);

  if (blocking.length > 0) {
    fail(`${blocking.length} new finding(s) at or above "${failOn}" severity introduced since the last scan.`, "findings");
    return;
  }

  setOutput("result", "passed");
  notice(`No untriaged new findings at or above "${failOn}" severity. (${newFindings.length} new finding(s) below threshold or triaged.)`);
}

async function main() {
  const onError = getInput("on-error", { defaultValue: "fail" }).toLowerCase();
  if (onError !== "fail" && onError !== "warn") fail(`on-error must be "fail" or "warn" — got "${onError}"`);
  const mode = getInput("mode", { defaultValue: "scan" }).toLowerCase();
  if (mode === "dependencies") return runDependencies();
  if (mode === "parts-list") return runPartsList();
  if (mode !== "scan") {
    fail(`mode must be "scan", "dependencies" or "parts-list" — got "${mode}"`);
    return;
  }
  return runScan();
}

module.exports = { main, DEFAULT_API_BASE_URL, isTriaged, blockingFindings, lockfilesIn, blockingVulnerabilities, buildDependencyComment, buildScanComment, LOCKFILE_COMPANIONS };

// Run only as the action's entry point — requiring this file (the unit tests
// do) must not start a scan.
if (require.main === module) {
  main().catch((err) => {
    if (err instanceof ActionFailure) return; // fail() has said why and set the exit code
    console.log(`::error title=${ENDINGS.service.title}::${commandText(err.stack || err.message)}`);
    setOutput("result", "error");
    process.exitCode = 2;
  });
}
