// Checks a WAF verdict from WhatWaf before anyone relies on it.
//
// WhatWaf names a product when a page's text matches a pattern, and some
// patterns match ordinary pages: its ModSecurity one matches "The page you are
// looking for", so any site with a normal 404 page "has" ModSecurity. A false
// "WAF detected" lowers other findings' priority, so it needs one of:
//   - a response header or cookie that only that vendor's edge sets, or
//   - an obvious attack refused where the same request without it was served.
//
// Three GET requests to the scanned address itself. Redirects are not
// followed: the address they lead to may not be the customer's to test.
import { haltableFetch } from "../../lib/toolHalt";

const TIMEOUT_MS = 10_000;
/** What WAFs answer a refused request with. 429 is rate limiting, 404 and 500 are the app's own. */
const BLOCK_STATUSES = new Set([403, 406, 501]);
const ATTACK = `<script>alert(1)</script>' OR '1'='1' -- ../../etc/passwd`;

/** Headers and cookies set only by a product that filters web requests. */
const EDGE_SIGNS: { name: string; header: string; pattern: RegExp }[] = [
  { name: "Cloudflare", header: "cf-ray", pattern: /.+/ },
  { name: "Sucuri", header: "x-sucuri-id", pattern: /.+/ },
  { name: "Imperva Incapsula", header: "x-iinfo", pattern: /.+/ },
  { name: "Imperva Incapsula", header: "set-cookie", pattern: /\b(?:incap_ses|visid_incap)_/i },
  { name: "AWS WAF", header: "x-amzn-waf-action", pattern: /.+/ },
  { name: "FortiWeb", header: "set-cookie", pattern: /\bFORTIWAFSID=/i },
  { name: "Barracuda", header: "set-cookie", pattern: /\bbarra_counter_session=/i },
  { name: "ModSecurity", header: "server", pattern: /mod_security/i },
];

export type WafEvidence =
  /** `name` is set when a header says which product it is. */
  | { status: "confirmed"; name: string | null; evidence: string }
  /** The attack got the same treatment as an ordinary request, and nothing names a WAF. */
  | { status: "refuted"; evidence: string }
  /** The requests failed, or the site refuses ordinary requests too. */
  | { status: "unknown"; note: string };

async function request(targetUrl: string, value: string | null): Promise<{ status: number; headers: Headers }> {
  const url = new URL(targetUrl);
  url.hash = "";
  if (value !== null) url.searchParams.set("q", value);
  const res = await haltableFetch(url, { redirect: "manual", signal: AbortSignal.timeout(TIMEOUT_MS) });
  await res.body?.cancel();
  return { status: res.status, headers: res.headers };
}

export async function gatherWafEvidence(targetUrl: string): Promise<WafEvidence> {
  try {
    const plain = await request(targetUrl, null);
    const harmless = await request(targetUrl, "hello");
    const attack = await request(targetUrl, ATTACK);

    for (const { headers } of [plain, harmless, attack]) {
      const sign = EDGE_SIGNS.find((s) => s.pattern.test(headers.get(s.header) ?? ""));
      if (sign) return { status: "confirmed", name: sign.name, evidence: `The site's responses carry ${sign.name}'s "${sign.header}" header.` };
    }
    if (plain.status >= 400 || harmless.status >= 400) {
      return { status: "unknown", note: `the site answered ordinary requests with HTTP ${plain.status} and ${harmless.status}, so a refused attack would prove nothing` };
    }
    if (BLOCK_STATUSES.has(attack.status)) {
      return { status: "confirmed", name: null, evidence: `A test request containing an obvious attack was refused (HTTP ${attack.status}), while the same request without it was served (HTTP ${harmless.status}).` };
    }
    return { status: "refuted", evidence: `A test request containing an obvious attack wasn't blocked (HTTP ${attack.status}), and no response carried a firewall's own headers.` };
  } catch (err) {
    return { status: "unknown", note: `the check for a firewall failed: ${(err as Error).message}` };
  }
}
