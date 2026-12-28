// Which copy of the site this is (docs/STAGING-PLAN.md). The staging site is
// built with NEXT_PUBLIC_SITE_ENV=staging; the live site leaves it unset. Both
// values are fixed when the site is built, so this is safe in browser code.

/** True on the staging site. */
export function isStagingSite(): boolean {
  return process.env.NEXT_PUBLIC_SITE_ENV === "staging";
}

/** True where developer hints may show: a local dev server or staging, never the live site. */
export function showsDeveloperHints(): boolean {
  return process.env.NODE_ENV === "development" || isStagingSite();
}
