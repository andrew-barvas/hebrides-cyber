// What to do when a queued scan fails, and what to tell the customer (S2).
//
// Pure and dependency-free: the worker decides with it, and the dashboard, the
// run-scan route and the email all take their words from it. scan_jobs.last_error
// keeps the raw text for admins; customers only ever see customerFailureText().

/** Why a scan finally failed, as stored in scan_jobs.failure_code (migration 108). */
export type ScanFailureCode =
  | "temporary"
  | "unreachable"
  | "ownership"
  | "off_limits"
  | "blocked_address"
  | "invalid_target"
  | "not_allowed"
  | "stopped"
  | "cancelled"
  | "test_not_repeated"
  | "internal";

export type FailureClass = { temporary: boolean; code: ScanFailureCode };

export const MAX_AUTO_RETRIES = 2;
/** Wait before the first and second retry. Both fit in one worker run (TIME_BUDGET_MS). */
export const RETRY_DELAYS_MS: readonly number[] = [2 * 60_000, 10 * 60_000];

// Checked first, so a refusal that happens to mention a network fault stays a refusal.
const PERMANENT: ReadonlyArray<[RegExp, ScanFailureCode]> = [
  [/testing was stopped part-way/i, "stopped"],
  [/restricted (?:private )?(?:range|IP)|private range|private IP/i, "blocked_address"],
  [/invalid URL|only https?:\/\/.* permitted/i, "invalid_target"],
  [/\bownership\b|not verified/i, "ownership"],
  [/out of scope|outside .*scope|\bplan (?:does not|doesn't)|not (?:authori[sz]ed|permitted|allowed)|unauthori[sz]ed|authori[sz]ation|forbidden|permission denied|switched off/i, "not_allowed"],
];

const TEMPORARY: readonly RegExp[] = [
  /fetch failed|network (?:error|request failed|timeout)|socket hang up|other side closed|upstream connect error/i,
  /\b(?:ECONNRESET|ECONNREFUSED|ECONNABORTED|ETIMEDOUT|ESOCKETTIMEDOUT|EPIPE|EAI_AGAIN|ENETUNREACH|EHOSTUNREACH|ENETDOWN|UND_ERR_\w+)\b/,
  /\btime(?:d)?[ -]?out\b|operation was aborted/i,
  /connection (?:reset|refused|closed|terminated|timed out)|terminating connection|too many (?:connections|clients|requests)|could not connect to server/i,
  // Our own database, after three tries (saveForSure.ts).
  /^could not save that the scan finished/i,
  /\b(?:bad gateway|service unavailable|gateway time-?out)\b/i,
  /\b(?:status(?: code)?|HTTP)[ :]*(?:429|502|503|504|52[0-4])\b/i,
];

/**
 * Is this failure worth trying again? An error nobody recognises is permanent:
 * a retry sends real scan traffic at a customer's site again, and an unknown
 * error is most often a bug that fails the same way each time, so retrying
 * would only delay telling them.
 */
export function classifyScanFailure(message: string): FailureClass {
  for (const [pattern, code] of PERMANENT) if (pattern.test(message)) return { temporary: false, code };
  if (/could not resolve hostname/i.test(message)) return { temporary: true, code: "unreachable" };
  if (TEMPORARY.some((p) => p.test(message))) return { temporary: true, code: "temporary" };
  return { temporary: false, code: "internal" };
}

/**
 * A run that asked for an offensive-only tool is never repeated automatically,
 * whatever failed: a stopped test must stay stopped, and attack traffic is only
 * ever sent because a person asked for it.
 */
export function decideRetry(input: { temporary: boolean; offensive: boolean; retryCount: number }): { retry: true; delayMs: number } | { retry: false } {
  if (!input.temporary || input.offensive || input.retryCount >= MAX_AUTO_RETRIES) return { retry: false };
  return { retry: true, delayMs: RETRY_DELAYS_MS[input.retryCount] };
}

const TEXT: ReadonlyMap<string, string> = new Map<ScanFailureCode, string>([
  ["temporary", "A temporary problem, such as a network fault, stopped this scan from finishing. Please run it again later."],
  ["unreachable", "We couldn't find this site's address. Check the domain is spelled correctly and its DNS is working, then run the scan again."],
  ["ownership", "This domain isn't verified on your account, so we didn't scan it. Verify it under Dashboard → Assets, then run the scan again."],
  ["off_limits", "This site is marked as not yours to test, so we didn't scan it. If that's wrong, change it under Dashboard → Assets, then run the scan again."],
  ["blocked_address", "This site points to a private or reserved network address, which we don't scan. Check its DNS records, then run the scan again."],
  ["invalid_target", "This isn't a web address we can scan. Check it starts with http:// or https://, then run the scan again."],
  ["not_allowed", "This scan isn't allowed with your current plan or authorisation, so it didn't finish. Contact us if you think that's wrong."],
  ["stopped", "Testing of this site was stopped, or isn't allowed at the moment, so this scan ended early. The test won't restart on its own, and no results were saved."],
  ["cancelled", "This scan was cancelled. No results were saved, and your findings haven't changed."],
  ["test_not_repeated", "This test was interrupted before it finished. We never repeat this kind of test automatically, so start it again when you're ready."],
  ["internal", "Something went wrong on our side and this scan couldn't finish. Please run it again, and contact us if it keeps happening."],
]);

const FALLBACK = "This scan didn't finish. Please run it again, and contact us if it keeps happening.";

/** Plain words for a stored failure code. Unknown and missing codes get a general sentence. */
export function customerFailureText(code: string | null | undefined): string {
  return TEXT.get(code ?? "") ?? FALLBACK;
}

/** What a scan its customer cancelled says about itself. */
export const CANCELLED_DETAIL = "Cancelled by the customer.";
