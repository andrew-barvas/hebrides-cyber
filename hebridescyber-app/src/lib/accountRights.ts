// What each team role may do on the account owner's scans and sites. The pages
// use it to leave out a button that would only fail (SC-34). Hiding isn't the
// check: every route still decides for itself, and
// src/__tests__/api/accountRights.test.ts runs the routes as each role to hold
// this list to what they allow.

/** Roles that may act on the owner's scans; auditor and member only read them. */
export const ACTING_ROLES: ReadonlySet<string> = new Set(["admin", "developer"]);

const ALLOWED = {
  // Acting on the owner's behalf (teamAccess.ts's callerCanActFor).
  rescan: ACTING_ROLES,
  cancel: ACTING_ROLES,
  retest: ACTING_ROLES,
  triage: ACTING_ROLES,
  ticket: ACTING_ROLES,
  /** How much a monitored site matters (assetRegister/access.ts). */
  siteImportance: new Set(["admin"]),
  /** An agency's clients: see, sort and report on them (clientsHttp.ts). Not the read-only roles: a client may hold one, and mustn't learn who the others are. */
  clients: ACTING_ROLES,
  // The owner's alone.
  export: new Set<string>(),
  aiFix: new Set<string>(),
  /** Opens a pull request in the owner's repository. */
  fixPr: new Set<string>(),
  share: new Set<string>(),
  /** The route lets an acting role make one, but it lists only your own plans, so they'd never see it again. */
  fixPlan: new Set<string>(),
  deleteScan: new Set<string>(),
  /** The site's settings, public profile and trust documents. */
  siteSettings: new Set<string>(),
} satisfies Record<string, ReadonlySet<string>>;

export type AccountAction = keyof typeof ALLOWED;
export type AccountRights = Readonly<Record<AccountAction, boolean>>;

/** What a role may do: "owner" everything, null or a role we don't know nothing. */
export function rightsFor(role: string | null): AccountRights {
  return Object.fromEntries(
    Object.entries(ALLOWED).map(([action, roles]) => [action, role === "owner" || (role !== null && roles.has(role))])
  ) as AccountRights;
}
