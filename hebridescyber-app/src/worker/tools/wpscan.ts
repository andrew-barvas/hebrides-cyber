// WPScan CLI integration — deeper WordPress scanning than the API-only
// wpvdb.ts path. Finds theme vulnerabilities, config backups, database
// exports, TimThumb, and additional user enumeration methods.
//
// Reuses the existing WPSCAN_API_TOKEN env var already wired into
// scheduled-scans.yml. When the binary is absent, returns
// { status: "not_configured" } so the worker continues gracefully.
//
// Written against wpscan 4.2.1 (docker/scan-tools.sh). Its JSON keys for what
// we read are unchanged from 3.8 (4.x only adds fields such as a
// vulnerability's `uuid` and `poc`), and every --enumerate choice passed
// below still exists. 4.x no longer enumerates anything by default, so the
// explicit --enumerate is required.
//
// Evidence discipline (CLAUDE.md rule 7): "completed" only for JSON that
// carries `stop_time` (written only when the scan finished) from an exit of 0
// (clean) or 5 (vulnerabilities found). Everything else is "error": output
// that isn't JSON, a `scan_aborted` reason (not WordPress, unreachable, a bad
// option), any other exit code, a timeout. The note never quotes the error
// message, which holds the full command line and so the API token.

import { execTool } from "../../lib/execTool";

const execFileAsync = execTool;

const WPSCAN_TIMEOUT_MS = 180_000;

export type WpScanFinding = {
  type: "vulnerability" | "misconfiguration";
  title: string;
  detail: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  slug?: string;
  cveIds?: string[];
  fixedIn?: string;
};

export type WpScanCliResult =
  | { status: "completed"; findings: WpScanFinding[]; /** checkIds this run couldn't settle (findingLifecycle.ts). */ incompleteChecks?: string[] }
  | { status: "not_configured"; findings: [] }
  | { status: "error"; findings: []; note: string };

type WpScanJson = {
  /** Set instead of results when the scan stopped early; the value is wpscan's reason. */
  scan_aborted?: string;
  /** Written by the "finished" section, so present only when the scan ran to the end. */
  stop_time?: number;
  /** How the vulnerability lookup went (4.x: app/views/json/vuln_api/status.erb). */
  vuln_api?: { error?: string; http_error?: string; parse_error?: string; requests_remaining?: number | string };
  interesting_findings?: Array<{
    type?: string;
    url?: string;
    to_s?: string;
    references?: Record<string, string[]>;
  }>;
  main_theme?: {
    slug?: string;
    version?: { number?: string };
    vulnerabilities?: Array<{
      title?: string;
      fixed_in?: string;
      references?: { cve?: string[]; url?: string[] };
    }>;
  };
  themes?: Record<
    string,
    {
      version?: { number?: string };
      vulnerabilities?: Array<{
        title?: string;
        fixed_in?: string;
        references?: { cve?: string[]; url?: string[] };
      }>;
    }
  >;
  config_backups?: Record<string, Record<string, unknown>>;
  db_exports?: Record<string, Record<string, unknown>>;
  users?: Record<string, { username?: string }>;
  timthumbs?: { [url: string]: Record<string, unknown> };
};

function parseFindings(raw: WpScanJson): WpScanFinding[] {
  const findings: WpScanFinding[] = [];

  for (const [url] of Object.entries(raw.config_backups ?? {})) {
    findings.push({
      type: "misconfiguration",
      title: "WordPress config backup accessible",
      detail: `Configuration backup found at: ${url}`,
      severity: "high",
      slug: "config-backup",
    });
  }

  for (const [url] of Object.entries(raw.db_exports ?? {})) {
    findings.push({
      type: "misconfiguration",
      title: "WordPress database export accessible",
      detail: `Database export found at: ${url}`,
      severity: "critical",
      slug: "db-export",
    });
  }

  for (const [url] of Object.entries(raw.timthumbs ?? {})) {
    findings.push({
      type: "vulnerability",
      title: "TimThumb script detected",
      detail: `TimThumb found at: ${url}. Historic RFI/RCE vector.`,
      severity: "high",
      slug: "timthumb",
    });
  }

  const allThemes = {
    ...(raw.main_theme ? { [raw.main_theme.slug ?? "main"]: raw.main_theme } : {}),
    ...(raw.themes ?? {}),
  };

  for (const [slug, theme] of Object.entries(allThemes)) {
    for (const vuln of theme.vulnerabilities ?? []) {
      findings.push({
        type: "vulnerability",
        title: vuln.title ?? `Theme vulnerability: ${slug}`,
        detail: `Theme "${slug}" ${theme.version?.number ? `v${theme.version.number}` : ""} — ${vuln.title ?? "known vulnerability"}`,
        severity: "high",
        slug,
        cveIds: vuln.references?.cve?.map((c) => `CVE-${c}`) ?? [],
        fixedIn: vuln.fixed_in ?? undefined,
      });
    }
  }

  return findings;
}

export async function runWpScanCli(targetUrl: string): Promise<WpScanCliResult> {
  const apiToken = process.env.WPSCAN_API_TOKEN;

  const args = [
    "--url", targetUrl,
    "--format", "json",
    "--no-banner",
    "--random-user-agent",
    "--detection-mode", "mixed",
    "--enumerate", "vt,cb,dbe,tt",
  ];

  if (apiToken) {
    args.push("--api-token", apiToken);
  }

  let stdout: string;
  let exitCode: number;
  try {
    ({ stdout } = await execFileAsync("wpscan", args, {
      timeout: WPSCAN_TIMEOUT_MS,
      // Node's 1 MiB default would cut off a large site's JSON mid-document.
      maxBuffer: 10 * 1024 * 1024,
    }));
    exitCode = 0;
  } catch (err) {
    const error = err as { code?: unknown; signal?: unknown; killed?: boolean; stdout?: string };
    if (error.code === "ENOENT") {
      return { status: "not_configured", findings: [] };
    }
    if (typeof error.code !== "number") {
      // Killed by the timeout or a signal, or failed to start: no exit code.
      const how = error.killed ? `timed out after ${WPSCAN_TIMEOUT_MS / 1000}s` : `did not run to an exit (${String(error.signal ?? error.code ?? "unknown")})`;
      return { status: "error", findings: [], note: `wpscan ${how}` };
    }
    stdout = error.stdout ?? "";
    exitCode = error.code;
  }
  return interpretWpScanOutput(stdout, exitCode);
}

/** wpscan's exit codes (lib/wpscan/exit_code.rb): 0 finished clean, 5 finished with vulnerabilities. */
const FINISHED_EXIT_CODES = new Set([0, 5]);

/** No token, no answer, an unreadable one, or the day's lookups used up (perhaps part-way through this scan). */
const lookupFailed = (api: WpScanJson["vuln_api"]): boolean =>
  Boolean(api?.error || api?.http_error || api?.parse_error) || (api?.requests_remaining !== undefined && Number(api.requests_remaining) <= 0);

export function interpretWpScanOutput(stdout: string, exitCode: number): WpScanCliResult {
  let parsed: WpScanJson;
  try {
    parsed = JSON.parse(stdout) as WpScanJson;
  } catch {
    return { status: "error", findings: [], note: `wpscan output was not JSON (exit code ${exitCode})` };
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { status: "error", findings: [], note: `wpscan output was not a JSON object (exit code ${exitCode})` };
  }
  if (parsed.scan_aborted !== undefined) {
    return { status: "error", findings: [], note: `wpscan scan aborted: ${String(parsed.scan_aborted).slice(0, 300)}` };
  }
  if (!FINISHED_EXIT_CODES.has(exitCode)) {
    return { status: "error", findings: [], note: `wpscan exited with code ${exitCode}` };
  }
  if (typeof parsed.stop_time !== "number") {
    return { status: "error", findings: [], note: "wpscan output has no stop_time, so the scan did not finish" };
  }
  // A failed lookup means themes went unchecked, not that they are clean.
  return { status: "completed", findings: parseFindings(parsed), ...(lookupFailed(parsed.vuln_api) ? { incompleteChecks: ["wpscan.theme-vulnerability"] } : {}) };
}
