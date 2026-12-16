import { describe, expect, it } from "vitest";
import { EXPOSURE_TOOLS, enablesOffensiveTools, isNonIntrusiveProfile, resolveToolConfig } from "../scanProfiles";
import { SAFE_CHECK_ALLOWLIST, threatDraftSchema } from "./catalogue";
import { ASSET_KINDS } from "./reasons";
import { checksForAsset, needsPortTools, recheckScanConfig, RECHECKABLE_KINDS, SAFE_CHECKS, SAFE_CHECK_KEYS } from "./safeChecks";

/** Tools that match templates, crawl or send anything beyond a version read. None may ever run in a recheck. */
const NOT_A_VERSION_READ = ["nuclei", "zap", "sqlmap", "commix", "dalfox", "kiterunner", "arjun", "strix", "cairn", "credentialSpray", "contentDiscovery"] as const;

const enabled = (keys: readonly string[]) => {
  const { profile, toolOverrides } = recheckScanConfig(keys);
  const config = resolveToolConfig(profile, toolOverrides);
  return Object.entries(config).filter(([, on]) => on).map(([tool]) => tool).sort();
};

describe("the safe-check allowlist", () => {
  it("is the catalogue's allowlist, with keys the database accepts", () => {
    expect(SAFE_CHECK_ALLOWLIST).toEqual(SAFE_CHECK_KEYS);
    expect(new Set(SAFE_CHECK_KEYS).size).toBe(SAFE_CHECKS.length);
    for (const key of SAFE_CHECK_KEYS) expect(key).toMatch(/^[a-z0-9][a-z0-9._-]{0,99}$/);
    const shape = threatDraftSchema.shape.safeChecks;
    expect(shape.safeParse([...SAFE_CHECK_KEYS]).success).toBe(true);
    expect(shape.safeParse(["nuclei.cve-2026-0001"]).success).toBe(false);
  });

  it("names only tools the non-intrusive exposure profile runs, and never a template or payload tool", () => {
    for (const check of SAFE_CHECKS) {
      for (const tool of check.tools) {
        expect(EXPOSURE_TOOLS.has(tool)).toBe(true);
        expect(NOT_A_VERSION_READ as readonly string[]).not.toContain(tool);
      }
    }
  });
});

describe("recheckScanConfig", () => {
  it("runs only what the checks need, in the exposure profile", () => {
    expect(recheckScanConfig(["builtin.web-version"]).profile).toBe("exposure");
    expect(isNonIntrusiveProfile(recheckScanConfig([]).profile)).toBe(true);
    expect(enabled(["builtin.web-version"])).toEqual([]);
    expect(enabled(["builtin.service-version"])).toEqual(["networkExposure", "nmap"]);
  });

  it("drops keys that aren't on the list, however they got there", () => {
    expect(enabled(["nuclei", "nuclei.cve-2026-0001", "sqlmap", "__proto__"])).toEqual([]);
    expect(enabled([...SAFE_CHECK_KEYS, "nuclei"])).toEqual(["networkExposure", "nmap"]);
    for (const tool of NOT_A_VERSION_READ) expect(enabled([...SAFE_CHECK_KEYS, tool])).not.toContain(tool);
  });

  it("never enables an offensive tool", () => {
    const { profile, toolOverrides } = recheckScanConfig([...SAFE_CHECK_KEYS]);
    expect(enablesOffensiveTools(profile, toolOverrides)).toBe(false);
  });
});

describe("checksForAsset", () => {
  it("picks the version probe for the kind of asset, and nothing for what we can't scan", () => {
    expect(checksForAsset("web_host").map((c) => c.key)).toEqual(["builtin.web-version"]);
    expect(checksForAsset("service", ["builtin.web-version", "nuclei.x"]).map((c) => c.key)).toEqual(["builtin.service-version"]);
    for (const kind of ASSET_KINDS) expect(checksForAsset(kind).length > 0).toBe(RECHECKABLE_KINDS.has(kind));
    expect(RECHECKABLE_KINDS.has("device")).toBe(false);
    expect(RECHECKABLE_KINDS.has("kit_item")).toBe(false);
  });

  it("knows which checks need the port tools", () => {
    expect(needsPortTools(["builtin.web-version"])).toBe(false);
    expect(needsPortTools(["builtin.service-version"])).toBe(true);
    expect(needsPortTools(["unknown"])).toBe(false);
  });
});
