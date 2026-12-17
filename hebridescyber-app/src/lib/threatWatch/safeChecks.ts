// The safe-check allowlist (docs/THREAT-WATCH.md §5.4): everything "Check
// it's fixed" may run. Code-reviewed, and the only list there is: a threat in
// the catalogue can name a key from here, never add one.
//
// Phase 5 ships two built-in version probes and no nuclei template. They read
// exactly what the match rules read, so a recheck answers the question the
// engine asked. To add a template later it must be detection or version only,
// send no payload, pass the `exposure` profile's nuclei filter, be pinned by
// id and version, and have a bench fixture and expectation (rule 14): widen
// SafeCheck with a template id, and extend safeChecks.test.ts with its tags.
//
// recheckScanConfig() is what the worker runs, with versionRecheck.ts and not
// the passive suite: the versions the website shows, plus the tools the checks
// need from the non-intrusive `exposure` profile. It filters the
// stored keys through the allowlist and EXPOSURE_TOOLS again, so a row edited
// by hand can't widen a scan.
import { EXPOSURE_TOOLS, type ExtendedToolName, type ScanProfile } from "../scanProfiles";
import type { AssetKind } from "./reasons";

export type SafeCheck = {
  key: string;
  /** The kind of asset whose evidence this check refreshes. */
  assetKind: AssetKind;
  /** Tools it needs on top of reading the versions the website shows, which always happens. */
  tools: readonly ExtendedToolName[];
  /** Shown to the customer next to the button. */
  description: string;
};

export const SAFE_CHECKS: readonly SafeCheck[] = [
  {
    key: "builtin.web-version",
    assetKind: "web_host",
    tools: [],
    description: "We load the site again and read the software versions it shows.",
  },
  {
    key: "builtin.service-version",
    assetKind: "service",
    tools: ["networkExposure", "nmap"],
    description: "We load the site, look at its open ports again, and read the version each service announces.",
  },
];

export const SAFE_CHECK_KEYS: readonly string[] = SAFE_CHECKS.map((c) => c.key);
const BY_KEY = new Map(SAFE_CHECKS.map((c) => [c.key, c]));

/** Asset kinds we can scan again ourselves. A device reports in, and office kit is typed in. */
export const RECHECKABLE_KINDS: ReadonlySet<AssetKind> = new Set(SAFE_CHECKS.map((c) => c.assetKind));

/**
 * The checks a recheck of this asset runs: the version probe for its kind,
 * plus any allowlisted check the threat names for that kind. Unknown keys and
 * other kinds' checks are dropped. Empty when we can't scan this kind.
 */
export function checksForAsset(kind: AssetKind, named: readonly string[] = []): SafeCheck[] {
  return SAFE_CHECKS.filter((c) => c.assetKind === kind && (c.key.startsWith("builtin.") || named.includes(c.key)));
}

export type RecheckScanConfig = { profile: ScanProfile; toolOverrides: Partial<Record<ExtendedToolName, boolean>> };

/** The scan for these check keys. Keys not on the allowlist add nothing. */
export function recheckScanConfig(keys: readonly string[]): RecheckScanConfig {
  const wanted = new Set<ExtendedToolName>();
  for (const key of keys) for (const tool of BY_KEY.get(key)?.tools ?? []) if (EXPOSURE_TOOLS.has(tool)) wanted.add(tool);
  const toolOverrides: Partial<Record<ExtendedToolName, boolean>> = {};
  for (const tool of EXPOSURE_TOOLS) toolOverrides[tool] = wanted.has(tool);
  return { profile: "exposure", toolOverrides };
}

/** Do these checks need a worker with the port tools (nmap, naabu)? */
export const needsPortTools = (keys: readonly string[]) => keys.some((k) => (BY_KEY.get(k)?.tools.length ?? 0) > 0);
