// Signed-in crawl: the E-70 crawler run with the target's saved sign-in
// (siteLogin.ts, target_auth_credentials), so pages behind the login
// wall get the same page-level checks as public ones.
//
// Safety rules (docs/AUTHENTICATED-CRAWL.md):
// - Read-only: the crawler only ever issues GETs, and while signed in it also
//   skips links that can spend money or change account state (crawler.ts
//   AUTH_ACTION_URL_RE) on top of the logout/delete rules it always has.
// - The credential is only sent to the target's own host (the crawler never
//   follows a redirect off-site) and is never stored in or echoed by a result.
// - Evidence discipline: if the credential is not accepted (401/403, or the
//   start page lands on a login page) the result is "error", never an empty
//   "checked" — a crawl of the login page says nothing about the app behind it.
//   The same goes for a session that ends part-way: afterwards we look for a
//   page that refuses a visitor without the credential, and check it still
//   opens for us. No such page means "partial", never "checked".
// - Results are namespaced `crawl.auth.*` so signed-in and anonymous findings
//   never merge or resolve each other.
import { CRAWL_LIMITS, CRAWLER_USER_AGENT, checkCrawl, isSameSite, keptEncrypted, normaliseUrl, signInSigns, type CrawledPage, type CrawlResult, type SignInSigns } from "./crawler";
import { isNoAnswer } from "./httpProbe";
import { buildCrawlFindings } from "./crawlFindings";
import type { Finding } from "./index";
import { credentialHeaders, type AuthCredential } from "./siteLogin";

const LOGIN_PATH_RE = /\/(?:log-?in|sign-?in|sso|auth(?:enticate)?|session|account\/login)(?:[/.?]|$)/i;

/** Did the start request end on a login page it did not ask for? */
export function landedOnLoginWall(requested: string, finalUrl: string): boolean {
  const asked = new URL(requested);
  const landed = new URL(finalUrl);
  return landed.pathname !== asked.pathname && LOGIN_PATH_RE.test(landed.pathname) && !LOGIN_PATH_RE.test(asked.pathname);
}

const NOT_ACCEPTED = "The saved credential was not accepted";
const RECONNECT = "Save it again on the Assets page.";

/** Did we end up signed out: refused, on a login page, or sent to sign in on another site? */
export function refusedUs(requested: string, res: Response): boolean {
  if (res.status === 401 || res.status === 403) return true;
  // Only a redirect that leaves the site, or never ends, gets this far (openSignedIn).
  if (res.status >= 300 && res.status < 400 && res.headers.has("location")) return true;
  // A response made without a request (in tests) has no address to judge.
  return res.url !== "" && (!isSameSite(new URL(res.url), new URL(requested)) || landedOnLoginWall(requested, res.url));
}

/** The start page with the sign-in. Redirects are followed by hand: left to fetch, a key in a header of its own would go along to another site. */
export async function openSignedIn(targetUrl: string, headers: Record<string, string>, timeoutMs: number): Promise<Response> {
  const asked = new URL(targetUrl);
  const signal = AbortSignal.timeout(timeoutMs);
  let url = asked;
  for (let hop = 0; ; hop++) {
    const res = await fetch(url.href, { headers, redirect: "manual", signal });
    const location = res.headers.get("location");
    if (res.status < 300 || res.status >= 400 || !location || hop >= CRAWL_LIMITS.maxRedirects) return res;
    const next = normaliseUrl(location, url.href);
    // Off the site: the caller reads this redirect as being turned away.
    if (!next || !isSameSite(next, asked)) return res;
    await res.body?.cancel();
    url = keptEncrypted(next, asked);
  }
}

/** What a visitor sees at an address. `refused`: sent to sign in, or turned away. */
type View = SignInSigns & { refused: boolean };

/** Asks for one page, as a stranger or with the credential. null when it gave no usable answer. */
async function look(address: string, headers: Record<string, string>): Promise<View | null> {
  const asked = new URL(address);
  let url = asked;
  try {
    for (let hop = 0; hop <= CRAWL_LIMITS.maxRedirects; hop++) {
      // Followed by hand, so the credential never goes to another site.
      const res = await fetch(url.href, { redirect: "manual", signal: AbortSignal.timeout(CRAWL_LIMITS.requestTimeoutMs), headers: { accept: "text/html,*/*;q=0.5", "user-agent": CRAWLER_USER_AGENT, ...headers } });
      const location = res.headers.get("location");
      if (res.status >= 300 && res.status < 400 && location) {
        await res.body?.cancel();
        const next = normaliseUrl(location, url.href);
        if (!next) return null;
        if (!isSameSite(next, asked) || landedOnLoginWall(asked.href, next.href)) return { refused: true, form: false, signOut: false };
        url = keptEncrypted(next, asked);
        continue;
      }
      // Only pages that opened for us are asked for, so "not found" is a site hiding a private one.
      if (res.status === 401 || res.status === 403 || res.status === 404) {
        await res.body?.cancel();
        return { refused: true, form: false, signOut: false };
      }
      if (isNoAnswer(res.status) || res.status >= 400) {
        await res.body?.cancel();
        return null;
      }
      return { refused: false, ...signInSigns((await res.text()).slice(0, CRAWL_LIMITS.maxBodyChars)) };
    }
  } catch {
    // No answer: it can't show anything either way.
  }
  return null;
}

/** Is `ours` what someone signed in sees, given what a stranger sees? */
function looksSignedIn(ours: View, stranger: View): boolean {
  if (ours.refused) return false;
  return stranger.refused || (stranger.form && !ours.form) || (ours.signOut && !stranger.signOut);
}

/** Pages asked for again without the credential, at most. */
const MAX_STRANGER_LOOKS = 5;

/** "yes" when a page that only opens for someone signed in still opens for us. */
async function stillSignedIn(pages: CrawledPage[], headers: Record<string, string>): Promise<"yes" | "lost" | "unknown"> {
  const candidates = pages
    .filter((p) => p.status >= 200 && p.status < 300 && p.signIn && !LOGIN_PATH_RE.test(new URL(p.url).pathname))
    // A page with a way to sign out is the likeliest to be private. The sort keeps the start page first among equals.
    .sort((a, b) => Number(b.signIn!.signOut) - Number(a.signIn!.signOut))
    .slice(0, MAX_STRANGER_LOOKS);
  for (const page of candidates) {
    const stranger = await look(page.url, {});
    if (!stranger || !looksSignedIn({ refused: false, ...page.signIn! }, stranger)) continue;
    const ours = await look(page.url, headers);
    return ours ? (looksSignedIn(ours, stranger) ? "yes" : "lost") : "unknown";
  }
  return "unknown";
}

export async function checkAuthenticatedCrawl(targetUrl: string, credential: AuthCredential, options: { maxPages?: number; budgetMs?: number } = {}): Promise<CrawlResult> {
  const headers = credentialHeaders(credential);
  const crawl = await checkCrawl(targetUrl, { ...options, credentialHeaders: headers });
  if (crawl.status === "error") {
    return { status: "error", note: `Signed-in crawl could not run: ${crawl.note}` };
  }
  if (landedOnLoginWall(targetUrl, crawl.startUrl)) {
    return { status: "error", note: `${NOT_ACCEPTED} (the site redirected to its login page), so the signed-in pages were not crawled. ${RECONNECT}` };
  }
  // The crawl records a redirect off the site without following it: a sign-in service, for one.
  if (crawl.pages[0].status >= 300 && crawl.pages[0].status < 400) {
    return { status: "error", note: `${NOT_ACCEPTED} (the start page sent us to another site), so the signed-in pages were not crawled. ${RECONNECT}` };
  }

  const session = await stillSignedIn(crawl.pages, headers);
  if (session === "yes") return crawl;
  if (session === "lost") {
    return { status: "error", note: `The site stopped accepting the saved credential part-way through, so the signed-in pages were not fully checked. ${RECONNECT}` };
  }
  if (crawl.pages[0].signIn?.form) {
    return { status: "error", note: `${NOT_ACCEPTED} (the start page showed a sign-in form), so the signed-in pages were not crawled. ${RECONNECT}` };
  }
  const unconfirmed = "We couldn't confirm that we were signed in throughout, so problems found on signed-in pages before stay open.";
  return { ...crawl, status: "partial", note: crawl.note ? `${crawl.note} ${unconfirmed}` : unconfirmed };
}

/** Findings for a signed-in crawl, in the crawl.auth.* namespace. */
export function buildAuthenticatedCrawlFindings(crawl: CrawlResult | undefined): Finding[] {
  return buildCrawlFindings(crawl, { includeStart: true }).map((f) => ({
    ...f,
    checkId: f.checkId?.replace(/^crawl\./, "crawl.auth."),
    title: `${f.title} (signed in)`,
  }));
}
