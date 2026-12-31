// Reads a documented API with the customer's saved sign-in (siteLogin.ts), so
// what is behind the login gets looked at too. The checks anyone can run
// without signing in are in apiSpec.ts.
//
// Safety rules (docs/AUTHENTICATED-CRAWL.md):
// - GET only, one request an endpoint plus one as a stranger. Nothing that
//   sounds like an action (sign out, billing, export...) is asked for, nor
//   anything that needs a record number: it could be someone else's record.
// - The sign-in goes to the site's own https address and nowhere else. A
//   description is only text, and a path like "@other.example/x" would
//   otherwise send it to another server. Redirects aren't followed.
// - Nothing from an answer is kept but the names of its fields.
// - "completed" needs proof: an endpoint that turned a stranger away and let us
//   in, and still does at the end. Refused is "error"; no proof is "partial".
import type { SupabaseClient } from "@supabase/supabase-js";
import { haltableFetch } from "../toolHalt";
import {
  compact,
  excessDataFinding,
  FAILED_REASON,
  findSpec,
  LIMIT_REASON,
  MAX_COVERAGE_ROWS,
  MAX_ENDPOINTS_PER_CHECK,
  parseOpenApiSpec,
  REQUEST_TIMEOUT_MS,
  WRITES_REASON,
  type ApiEndpoint,
  type EndpointCoverage,
} from "./apiSpec";
import { skipReason } from "./crawler";
import type { Finding } from "./index";
import { API_SIGNED_IN_SHARED_CACHE } from "./remediationText";
import { credentialHeaders, type AuthCredential } from "./siteLogin";

type Coverage = { endpointsTested: number; endpointsTotal: number; coverage: EndpointCoverage[]; specSource: "stored" | "auto-discovered"; incompleteChecks?: string[] };

export type ApiSignedInResult =
  | ({ status: "completed" | "partial"; findings: Finding[]; note?: string } & Coverage)
  | ({ status: "error"; findings: Finding[]; note: string } & Partial<Coverage>)
  /** `note` when the sign-in is one only an API would use, so the customer should be told nothing was read with it. */
  | { status: "not_configured" | "not_applicable"; findings: Finding[]; note?: string };

const BUDGET_MS = 90_000;
const CHECKS = ["excessive-data", "undocumented-fields", "shared-cache"];

const OFF_SITE = "Its address isn't on this site, so we didn't send the sign-in there.";
const NEEDS_RECORD = "It needs a record's ID, and we don't guess at records.";
const NEEDS_DETAILS = "It needs details we don't have.";
const ACTION = "It sounds like it could change something, so we leave it alone.";
const TIME = "We ran out of time for this scan.";
const NOT_ALLOWED = "This sign-in isn't allowed to open it.";
const SENT_AWAY = "It sent us to another address.";
const NOT_THERE = "The site says it isn't there.";
const REFUSED = "It didn't accept this sign-in.";

const trimmed = (url: string) => url.replace(/\/+$/, "");

/** Where the API starts: the description's own address when that is on this site, else the site. */
export function specBaseUrl(spec: Record<string, unknown>, targetUrl: string): string {
  const site = trimmed(targetUrl);
  const server = Array.isArray(spec.servers) ? (spec.servers[0] as { url?: unknown } | undefined)?.url : spec.basePath;
  if (typeof server !== "string" || server.includes("{") || !URL.canParse(server, targetUrl)) return site;
  const url = new URL(server, targetUrl);
  return url.origin === new URL(targetUrl).origin && !url.username ? trimmed(url.origin + url.pathname) : site;
}

/** May a shared cache (a CDN, an office proxy) keep this answer to a signed-in request? RFC 9111, 3.5. */
function sharedCacheMayKeep(cacheControl: string | null): boolean {
  const said = (cacheControl ?? "").toLowerCase();
  if (/\bno-store\b|\bprivate\b/.test(said)) return false;
  return /\bpublic\b/.test(said) || /\bs-maxage\s*=\s*"?[1-9]/.test(said);
}

export async function checkApiSignedIn(targetUrl: string, credential: AuthCredential, supabaseAdmin: SupabaseClient, ownerId: string, options: { budgetMs?: number } = {}): Promise<ApiSignedInResult> {
  const deadline = Date.now() + (options.budgetMs ?? BUDGET_MS);
  try {
    if (new URL(targetUrl).protocol !== "https:") return { status: "error", findings: [], note: "This site's address isn't https://, so we didn't send the saved sign-in to its API." };

    const found = await findSpec(targetUrl, supabaseAdmin, ownerId);
    if (!found) {
      if (credential.type !== "header") return { status: "not_configured", findings: [] };
      return { status: "not_configured", findings: [], note: "We found no API description for this site, so no API endpoint was read with the saved sign-in. Upload one on the Integrations page." };
    }

    const endpoints = parseOpenApiSpec(found.spec);
    const base = specBaseUrl(found.spec, targetUrl);
    const origin = new URL(targetUrl).origin;
    const headers = { accept: "application/json, */*;q=0.5", ...credentialHeaders(credential) };
    const findings: Finding[] = [];
    const states = new Map<ApiEndpoint, Omit<EndpointCoverage, "method" | "path">>();
    const incomplete = new Set<string>();

    const get = async (url: string, signedIn: boolean): Promise<Response | null> => {
      try {
        const res = await haltableFetch(url, { method: "GET", headers: signedIn ? headers : { accept: headers.accept }, redirect: "manual", signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
        if (res.status !== 429 && res.status < 500) return res;
        await res.body?.cancel();
      } catch {
        // No answer.
      }
      return null;
    };
    const turnedAway = (res: Response) => res.status === 401 || res.status === 403 || res.status === 404 || (res.status >= 300 && res.status < 400);
    const leave = (ep: ApiEndpoint, state: "failed" | "skipped", reason: string) => {
      states.set(ep, { state, reason });
      for (const check of CHECKS) incomplete.add(`api-signed-in.${check}:${ep.path}`);
    };

    let asked = 0;
    let refused = 0;
    /** An endpoint that turned a stranger away and let us in. */
    let proof: string | null = null;
    for (const ep of endpoints) {
      if (ep.method !== "GET") {
        // Not ours to vouch for, and no finding of ours is about it.
        states.set(ep, { state: "skipped", reason: WRITES_REASON });
        continue;
      }
      const address = `${base}${ep.path}`;
      const url = URL.canParse(address) ? new URL(address) : null;
      if (!url || url.origin !== origin || url.username || url.password) leave(ep, "skipped", OFF_SITE);
      else if (ep.path.includes("{")) leave(ep, "skipped", NEEDS_RECORD);
      else if (ep.parameters.some((p) => p.required && p.in !== "path")) leave(ep, "skipped", NEEDS_DETAILS);
      else if (skipReason(url, true) === "action link") leave(ep, "skipped", ACTION);
      else if (asked >= MAX_ENDPOINTS_PER_CHECK) leave(ep, "skipped", LIMIT_REASON);
      else if (Date.now() >= deadline) leave(ep, "skipped", TIME);
      else {
        asked++;
        const ours = await get(url.href, true);
        if (!ours) {
          leave(ep, "failed", FAILED_REASON);
          continue;
        }
        if (ours.status < 200 || ours.status >= 300) {
          await ours.body?.cancel();
          if (ours.status === 401) refused++;
          leave(ep, "skipped", ours.status === 401 ? REFUSED : ours.status === 403 ? NOT_ALLOWED : ours.status === 404 || ours.status === 410 ? NOT_THERE : ours.status < 400 ? SENT_AWAY : NEEDS_DETAILS);
          continue;
        }
        states.set(ep, { state: "checked" });

        const excess = ep.responseProperties?.length ? await excessDataFinding(ep, ours, true) : null;
        if (excess) findings.push(excess);
        if (!ours.bodyUsed) await ours.body?.cancel();

        const stranger = await get(url.href, false);
        await stranger?.body?.cancel();
        if (!stranger) incomplete.add(`api-signed-in.shared-cache:${ep.path}`);
        else if (turnedAway(stranger)) {
          proof ??= url.href;
          if (sharedCacheMayKeep(ours.headers.get("cache-control"))) {
            findings.push({
              severity: "medium",
              title: `Private API answer may be kept by shared caches: GET ${ep.path} (signed in)`,
              detail: `This endpoint turns away anyone who isn't signed in, but its answer to a signed-in request says "Cache-Control: ${ours.headers.get("cache-control")}". That lets a CDN or an office proxy keep a copy, and it could then hand it to someone else.`,
              checkId: `api-signed-in.shared-cache:${ep.path}`,
              remediation: API_SIGNED_IN_SHARED_CACHE,
            });
          }
        }
      }
    }

    const coverage = endpoints.map((e) => ({ method: e.method, path: e.path, ...states.get(e)! }));
    const tested = coverage.filter((c) => c.state === "checked").length;
    const about: Coverage = {
      endpointsTested: tested,
      endpointsTotal: endpoints.length,
      coverage: coverage.slice(0, MAX_COVERAGE_ROWS),
      specSource: found.source,
      ...(incomplete.size ? { incompleteChecks: compact(incomplete) } : {}),
    };

    if (tested === 0 && refused > 0) return { status: "error", findings, note: "The saved sign-in wasn't accepted, so no API endpoint was checked with it. Save it again on the Assets page.", ...about };
    if (tested === 0) return { status: "partial", findings, note: "None of the API's endpoints could be read with the saved sign-in.", ...about };
    if (!proof) return { status: "partial", findings, note: "Every endpoint we read also answers people who aren't signed in, so we couldn't confirm the saved sign-in works.", ...about };
    const again = await get(proof, true);
    await again?.body?.cancel();
    if (!again) return { status: "partial", findings, note: "The API stopped answering, so we couldn't confirm we were signed in to the end.", ...about };
    if (turnedAway(again)) return { status: "error", findings, note: "The API stopped accepting the saved sign-in part-way through, so its endpoints weren't fully checked.", ...about };
    return { status: "completed", findings, ...about };
  } catch (err) {
    console.error("[apiSignedIn]", (err as Error).message);
    return { status: "error", findings: [], note: "The signed-in API check couldn't finish." };
  }
}
