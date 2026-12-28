// API key scopes (docs/THREAT-WATCH.md §7.1, migration 094). Pure.
//
// Keys made before migration 094 have LEGACY_SCOPES plus threats:read, which
// keeps what they could already do. A new key chooses its scopes;
// threats:write, summary:read, the sites scopes, devices:read and
// assistant:read are opt-in. Routes outside /api/v1 that accept a key ("legacy"
// routes) need every legacy scope, so a narrowed key can only do what its
// scopes say.

export const API_SCOPES = ["summary:read", "scans:read", "scans:write", "findings:read", "sites:read", "sites:write", "devices:read", "threats:read", "threats:write", "assistant:read"] as const;
export type ApiScope = (typeof API_SCOPES)[number];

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
  "threats:read": { label: "Read Threat Watch", help: "List threats and your exposures to them." },
  "threats:write": { label: "Update Threat Watch", help: "Change an exposure's status, assignee or patched date." },
  "assistant:read": {
    label: "Connect an AI assistant",
    help: "Let an AI assistant you choose ask questions about your account. It sees only what this key's other Read scopes allow, and can't start a scan or change anything. What it reads goes to the company that runs the assistant.",
  },
};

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
