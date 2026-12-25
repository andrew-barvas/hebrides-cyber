// The one switch for active testing: anything that sends test attack input to a
// customer's site, tries lists of paths or logins, or presses buttons on it.
//
// While it is off, every scan and recheck is passive, whatever the site's scan
// type, bundle or plan says. scanProfiles.ts applies it, and the public wording
// reads it too, so the site always describes what the scans really do.
//
// It is a constant and not a setting on purpose: the workers, the website and
// its wording can't disagree, and turning it on is a reviewed change. The owner
// decides that (OT-13). When turning it on, check the wording that goes with it.
const ACTIVE_TESTING_ENABLED: boolean = false;

/**
 * Findings last seen before this may have come from an active run, so a passive
 * one that doesn't see them proves nothing: they stay open. Must not be earlier
 * than the last active scan. If the switch is turned on and off again, move it.
 */
export const ACTIVE_TESTING_OFF_SINCE = "2026-12-29T00:00:00Z";

export function activeTestingEnabled(): boolean {
  return ACTIVE_TESTING_ENABLED;
}
