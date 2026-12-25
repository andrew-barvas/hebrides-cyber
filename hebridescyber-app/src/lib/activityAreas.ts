// The parts of an account's activity log. Apart from auditCatalogue.ts so the
// page doesn't carry the whole catalogue to the browser.
export const ACTIVITY_AREAS = {
  account: "Account and sign-in",
  team: "Team",
  keys: "Keys and connections",
  sites: "Sites and scans",
  findings: "Findings and fixes",
  assets: "Assets and kit",
  threats: "Threat Watch",
  testing: "Testing",
  reports: "Reports and sharing",
  training: "Training",
} as const;
export type ActivityArea = keyof typeof ACTIVITY_AREAS;
