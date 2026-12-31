// API key scopes (docs/THREAT-WATCH.md §7.1, migration 094). Pure.
//
// Keys made before migration 094 have LEGACY_SCOPES plus threats:read, which
// keeps what they could already do. A new key chooses its scopes;
// threats:write, software:write, activity:read, summary:read, the sites scopes, devices:read,
// assistant:read and engagements:read are opt-in. Routes outside /api/v1 that accept a key ("legacy"
// routes) need every legacy scope, so a narrowed key can only do what its
// scopes say.
//
// engagements:read is for Exploit, which isn't launched: only an account with an
// engagement is offered it, and nothing public names it (exploitLaunch.ts).
import { exploitLaunched } from "./exploitLaunch";

export const API_SCOPES = ["summary:read", "scans:read", "scans:write", "findings:read", "sites:read", "sites:write", "devices:read", "threats:read", "threats:write", "software:write", "activity:read", "assistant:read", "engagements:read"] as const;
export type ApiScope = (typeof API_SCOPES)[number];

/** Real and working, but not to be advertised yet. */
export const UNLAUNCHED_SCOPES: readonly ApiScope[] = ["engagements:read"];

/** The scopes to show. Without an engagement, only the ones we advertise. */
export function offeredScopes(hasEngagement: boolean): ApiScope[] {
  return API_SCOPES.filter((s) => hasEngagement || exploitLaunched() || !UNLAUNCHED_SCOPES.includes(s));
}

/** What every key could do before scopes existed. */
export const LEGACY_SCOPES: readonly ApiScope[] = ["scans:read", "scans:write", "findings:read"];

/** A new key's scopes when none are chosen, and what existing keys were given. */
export const DEFAULT_KEY_SCOPES: readonly ApiScope[] = [...LEGACY_SCOPES, "threats:read"];

export const SCOPE_LABELS: Record<ApiScope, { label: string; help: string }> = {
  "summary:read": { label: "Read the summary", help: "The Overview's counts for your whole account, with no site, device or finding named." },
  "scans:read": { label: "Read scans", help: "List scans, read their reports and check dependency changes." },
  "scans:write": { label: "Run scans", help: "Start scans." },
  "findings:read": { label: "Read findings", help: "List open findings across your sites." },
  "sites:read": { label: "Read sites", help: "List your monitored sites, and whether each is proved to be yours." },
  "sites:write": { label: "Add sites", help: "Start monitoring a site you've already proved is yours, up to your plan's limit." },
  "devices:read": { label: "Read devices", help: "List your devices with their patch status. It can't add or revoke one." },
  "threats:read": { label: "Read Threat Watch", help: "List threats, your exposures to them and your software parts lists." },
  "threats:write": { label: "Update Threat Watch", help: "Change an exposure's status, assignee or patched date." },
  "software:write": { label: "Send software parts lists", help: "Add a software parts list, or replace one of the same name. For a build that sends the list of what it ships." },
  "activity:read": { label: "Read the activity log", help: "Collect who changed what on your account, for your own log or security monitoring tools. It names people and their email addresses, so give it only to a key that needs it." },
  "assistant:read": {
    label: "Connect an AI assistant",
    help: "Let an AI assistant you choose ask questions about your account. It sees only what this key's other Read scopes allow, and can't start a scan or change anything. What it reads goes to the company that runs the assistant.",
  },
  "engagements:read": { label: "Read penetration tests", help: "Read your penetration tests: what was in scope, what we confirmed and the published report, with the evidence in it. This is more sensitive than scan findings, so give it only to a key that needs it. It can't start or change a test." },
};

/**
 * The least a key in a build system needs, by what the build does. The names
 * are used in the CI guide and action/README.md; githubActionApi.test.ts runs
 * the Action with exactly these scopes.
 */
export const BUILD_KEYS = {
  scan: { label: "Scan a site", scopes: ["scans:read", "scans:write"] },
  dependencies: { label: "Check dependencies", scopes: ["scans:read"] },
  "parts-list": { label: "Send a parts list", scopes: ["software:write"] },
} as const satisfies Record<string, { label: string; scopes: readonly ApiScope[] }>;

const BUILD_SCOPES: readonly ApiScope[] = Object.values(BUILD_KEYS).flatMap((k) => k.scopes);
const BUILD_NAME = /\b(ci|cd|cicd|github|gitlab|jenkins|bitbucket|azure devops|circleci|teamcity|builds?|pipelines?|deploy(ment)?s?)\b/i;

/**
 * What a key can do that no build of ours needs, when its name says it's for a
 * build. Empty for any other key: the name is all we have to go on.
 */
export function beyondABuild(name: string, scopes: readonly ApiScope[]): ApiScope[] {
  return BUILD_NAME.test(name.replace(/[_-]+/g, " ")) ? scopes.filter((s) => !BUILD_SCOPES.includes(s)) : [];
}

export function isApiScope(value: unknown): value is ApiScope {
  return typeof value === "string" && (API_SCOPES as readonly string[]).includes(value);
}

/** A stored scopes column as a list; an unreadable or missing one (before migration 094) is the defaults. */
export function readScopes(value: unknown): ApiScope[] {
  if (!Array.isArray(value)) return [...DEFAULT_KEY_SCOPES];
  return value.filter(isApiScope);
}

/** "legacy" means every LEGACY_SCOPES entry. */
export type RequiredScope = ApiScope | "legacy";

export function keyAllows(scopes: readonly ApiScope[], required: RequiredScope): boolean {
  if (required === "legacy") return LEGACY_SCOPES.every((s) => scopes.includes(s));
  return scopes.includes(required);
}

/** Sorted, de-duplicated, known scopes only. */
export function normaliseScopes(scopes: readonly string[]): ApiScope[] {
  return API_SCOPES.filter((s) => scopes.includes(s));
}
