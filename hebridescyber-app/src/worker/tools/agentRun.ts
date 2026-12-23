// Shared limits for the autonomous tools (strix.ts, cairn.ts): which target they
// may be given, which settings they can see, and which results are kept.
import { hostAllowedInRun, urlAllowedInRun } from "../../lib/toolHalt";

/** What any program needs to run. Everything else in the worker's environment, our secrets included, is left out. */
const BASIC_ENV = new Set(["PATH", "PATHEXT", "SYSTEMROOT", "HOME", "USERPROFILE", "USER", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TZ", "DOCKER_HOST", "SSL_CERT_FILE", "SSL_CERT_DIR", "NODE_ENV"]);

/** The environment for an autonomous tool: the basics, plus its own settings by prefix. */
export function agentEnv(ownPrefix: string): NodeJS.ProcessEnv {
  return Object.fromEntries(Object.entries(process.env).filter(([name]) => BASIC_ENV.has(name.toUpperCase()) || name.startsWith(ownPrefix))) as NodeJS.ProcessEnv;
}

/** Null when the target is one this run may touch, otherwise why not. */
export function refuseTarget(targetUrl: string): string | null {
  try {
    if (hostAllowedInRun(new URL(targetUrl).hostname)) return null;
  } catch {
    return "Invalid target URL";
  }
  return "Not started: the target is outside this run's agreed scope.";
}

/**
 * Keeps results about hosts in the run. One about any other host is dropped, not
 * shown to the customer as a finding on their site. The log gives a count only:
 * worker logs are public.
 */
export function keepInScope<T>(tool: string, targetUrl: string, entries: T[], where: (entry: T) => string | undefined): T[] {
  const kept = entries.filter((entry) => {
    const url = where(entry);
    return !url || urlAllowedInRun(url, targetUrl);
  });
  if (kept.length < entries.length) console.warn(`[${tool}] dropped ${entries.length - kept.length} result(s) about hosts outside the run's agreed scope`);
  return kept;
}
