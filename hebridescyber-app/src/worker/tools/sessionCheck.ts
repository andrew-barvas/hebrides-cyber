// Business logic / session management checks — no external binary.
//
// Probes the target for common session-management and business-logic
// issues: rate limiting detection, session fixation, and basic IDOR
// indicators. These are lightweight HTTP-based checks that complement
// the heavier active scanning tools.

import { haltableFetch } from "../../lib/toolHalt";
import { postShowsCredentialHandling } from "../../lib/scanners/businessLogic";
import { analyseTokens, describeTokenIssues, MIN_TOKEN_SAMPLES } from "../../lib/scanners/tokenEntropy";

export type SessionFinding = {
  type: "no-rate-limit" | "session-fixation" | "idor-indicator" | "session-no-rotation" | "weak-session-token";
  detail: string;
  url: string;
};

export type SessionCheckResult =
  | { status: "completed"; findings: SessionFinding[] }
  | { status: "error"; note: string };

const FETCH_TIMEOUT_MS = 10_000;
const RATE_LIMIT_BURST_COUNT = 10;
/** Fresh anonymous sessions sampled to judge token quality: a dozen plain GETs of the home page. */
const TOKEN_SAMPLE_COUNT = 12;
const SESSION_COOKIE_NAME = /^(session|sess|sid|jsessionid|phpsessid|asp\.net_sessionid|connect\.sid|laravel_session|ci_session)/i;

async function checkRateLimiting(targetUrl: string): Promise<SessionFinding[]> {
  const findings: SessionFinding[] = [];
  const loginPaths = ["/login", "/api/login", "/api/auth/login", "/signin", "/api/signin"];

  for (const path of loginPaths) {
    try {
      const url = new URL(path, targetUrl).href;
      const firstRes = await haltableFetch(url, {
        method: "HEAD",
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
      if (firstRes.status === 404 || firstRes.status === 405) continue;

      let blocked = false;
      let handlesCredentials = false;
      for (let i = 0; i < RATE_LIMIT_BURST_COUNT; i++) {
        const res = await haltableFetch(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ username: "test@example.com", password: "testpassword123" }),
          signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        });
        if (res.status === 429 || res.headers.has("retry-after") || res.headers.has("x-ratelimit-remaining")) {
          blocked = true;
          break;
        }
        if (postShowsCredentialHandling(res.status)) handlesCredentials = true;
        else if (i === 0) break; // first answer shows no login handling — not a login endpoint
      }

      // Same evidence rule as businessLogic.ts's checkRateLimiting: only a
      // path whose POSTs show credential handling (400/401/403/422/3xx) can be
      // judged. A client-rendered login page (Next.js, most SPAs) answers any
      // POST with itself — 200 — while real authentication goes to a separate
      // API (Supabase Auth, Auth0) this probe never touches. That page has
      // nothing to rate-limit; reporting it was a false positive (seen on our
      // own site), and it also marked Cyber Essentials "User access control"
      // as partial. Try the next candidate path instead.
      if (!blocked && !handlesCredentials) continue;

      if (!blocked) {
        findings.push({
          type: "no-rate-limit",
          detail: `Login endpoint ${path} accepted ${RATE_LIMIT_BURST_COUNT} rapid requests without rate limiting. This could allow brute-force attacks.`,
          url: path,
        });
      }
      break;
    } catch {
      // Path unreachable — try next
    }
  }

  return findings;
}

async function checkSessionFixation(targetUrl: string): Promise<SessionFinding[]> {
  const findings: SessionFinding[] = [];

  try {
    const res1 = await haltableFetch(targetUrl, {
      redirect: "follow",
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });

    const cookies1 = res1.headers.getSetCookie?.() ?? [];
    const sessionCookies1 = cookies1.filter((c) =>
      /^(session|sess|sid|jsessionid|phpsessid|asp\.net_sessionid)/i.test(c)
    );

    if (sessionCookies1.length > 0) {
      const res2 = await haltableFetch(targetUrl, {
        redirect: "follow",
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
        headers: {
          Cookie: sessionCookies1.map((c) => c.split(";")[0]).join("; "),
        },
      });

      const cookies2 = res2.headers.getSetCookie?.() ?? [];
      const sessionCookies2 = cookies2.filter((c) =>
        /^(session|sess|sid|jsessionid|phpsessid|asp\.net_sessionid)/i.test(c)
      );

      if (sessionCookies2.length === 0) {
        findings.push({
          type: "session-fixation",
          detail: "Server accepted a pre-set session cookie without issuing a new one. This may indicate session fixation vulnerability.",
          url: targetUrl,
        });
      }
    }
  } catch {
    // Can't reach the target
  }

  return findings;
}

async function checkIdorIndicators(targetUrl: string): Promise<SessionFinding[]> {
  const findings: SessionFinding[] = [];
  const idorPaths = [
    "/api/users/1",
    "/api/user/1",
    "/api/account/1",
    "/api/profile/1",
    "/api/v1/users/1",
  ];

  for (const path of idorPaths) {
    try {
      const url = new URL(path, targetUrl).href;
      const res = await haltableFetch(url, {
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
      if (res.status === 200) {
        const contentType = res.headers.get("content-type") ?? "";
        if (contentType.includes("json")) {
          findings.push({
            type: "idor-indicator",
            detail: `Endpoint ${path} returned JSON data with a sequential numeric ID without authentication. This may be an insecure direct object reference (IDOR).`,
            url: path,
          });
        }
      }
    } catch {
      // Path unreachable
    }
  }

  return findings;
}

/**
 * Sequencer: request the home page with no cookies a dozen times, collect the
 * session cookie each response sets, and statistically check the values
 * (tokenEntropy.ts). Only anonymous sessions are sampled, JWT-shaped values are
 * left to jwtAnalysis, and no token value is kept beyond this function.
 *
 * Sample too small, cookie never set, or every request failing is "nothing to
 * judge", not "weak" and not "strong".
 */
export async function checkSessionTokenQuality(targetUrl: string): Promise<SessionFinding[]> {
  const samples = new Map<string, string[]>();
  for (let i = 0; i < TOKEN_SAMPLE_COUNT; i++) {
    try {
      const res = await haltableFetch(targetUrl, { redirect: "manual", signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
      for (const raw of res.headers.getSetCookie?.() ?? []) {
        const [pair] = raw.split(";");
        const eq = pair.indexOf("=");
        if (eq <= 0) continue;
        const name = pair.slice(0, eq).trim();
        const value = pair.slice(eq + 1).trim();
        if (!SESSION_COOKIE_NAME.test(name) || value.startsWith("eyJ")) continue;
        samples.set(name, [...(samples.get(name) ?? []), value]);
      }
    } catch {
      // Request failed: that sample is simply missing.
    }
  }

  const findings: SessionFinding[] = [];
  for (const [name, values] of samples) {
    if (values.length < MIN_TOKEN_SAMPLES) continue;
    const detail = describeTokenIssues(name, analyseTokens(values));
    if (detail) findings.push({ type: "weak-session-token", detail, url: name });
  }
  return findings;
}

export async function runSessionCheck(targetUrl: string): Promise<SessionCheckResult> {
  try {
    const [rateLimitFindings, sessionFixationFindings, idorFindings, tokenFindings] = await Promise.allSettled([
      checkRateLimiting(targetUrl),
      checkSessionFixation(targetUrl),
      checkIdorIndicators(targetUrl),
      checkSessionTokenQuality(targetUrl),
    ]);

    const findings: SessionFinding[] = [
      ...(rateLimitFindings.status === "fulfilled" ? rateLimitFindings.value : []),
      ...(sessionFixationFindings.status === "fulfilled" ? sessionFixationFindings.value : []),
      ...(idorFindings.status === "fulfilled" ? idorFindings.value : []),
      ...(tokenFindings.status === "fulfilled" ? tokenFindings.value : []),
    ];

    return { status: "completed", findings };
  } catch (err) {
    return {
      status: "error",
      note: `Session check failed: ${(err as Error).message}`,
    };
  }
}
