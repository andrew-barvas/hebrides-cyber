import { describe, expect, it } from "vitest";
import { offeredScopes, BUILD_KEYS, DEFAULT_KEY_SCOPES, beyondABuild, keyAllows, normaliseScopes, readScopes } from "./apiScopes";

describe("keys for a build", () => {
  it("points out what a build's key doesn't need, and only on a key named for a build", () => {
    for (const name of ["GitHub Actions", "gitlab-runner", "my_ci_key", "Azure DevOps", "Build server"]) expect(beyondABuild(name, DEFAULT_KEY_SCOPES), name).toEqual(["findings:read", "threats:read"]);
    for (const name of ["Power BI", "Social media", "Rebuilding", "Claude"]) expect(beyondABuild(name, DEFAULT_KEY_SCOPES), name).toEqual([]);
  });

  it("has nothing to say about the choices we offer", () => {
    for (const { scopes } of Object.values(BUILD_KEYS)) expect(beyondABuild("GitHub Actions", scopes)).toEqual([]);
  });
});

describe("API key scopes (§7.1)", () => {
  it("reads a missing column as the defaults, and drops unknown scopes", () => {
    expect(readScopes(undefined)).toEqual([...DEFAULT_KEY_SCOPES]);
    expect(readScopes(["threats:read", "admin:all"])).toEqual(["threats:read"]);
  });

  it("checks one scope, or every legacy scope", () => {
    expect(keyAllows(["threats:read"], "threats:read")).toBe(true);
    expect(keyAllows(["threats:read"], "threats:write")).toBe(false);
    expect(keyAllows(DEFAULT_KEY_SCOPES, "legacy")).toBe(true);
    expect(keyAllows(["scans:read", "findings:read", "threats:read"], "legacy")).toBe(false);
  });

  it("never gives a key the summary unless someone chose it", () => {
    expect(DEFAULT_KEY_SCOPES).not.toContain("summary:read");
    expect(keyAllows(readScopes(undefined), "summary:read")).toBe(false);
    expect(keyAllows(["summary:read"], "legacy")).toBe(false);
  });

  it("never gives a key the sites or devices scopes unless someone chose them", () => {
    for (const scope of ["sites:read", "sites:write", "devices:read"] as const) {
      expect(DEFAULT_KEY_SCOPES).not.toContain(scope);
      expect(keyAllows(readScopes(undefined), scope)).toBe(false);
    }
    // Reading sites isn't adding them.
    expect(keyAllows(["sites:read"], "sites:write")).toBe(false);
  });

  it("never lets a key send parts lists unless someone chose it, threats:write included", () => {
    expect(keyAllows(DEFAULT_KEY_SCOPES, "software:write")).toBe(false);
    expect(keyAllows(["threats:read", "threats:write"], "software:write")).toBe(false);
  });

  it("never lets a key read the activity log unless someone chose it", () => {
    expect(DEFAULT_KEY_SCOPES).not.toContain("activity:read");
    expect(keyAllows(readScopes(undefined), "activity:read")).toBe(false);
    expect(offeredScopes(false)).toContain("activity:read");
  });

  it("normalises order and duplicates", () => {
    expect(normaliseScopes(["threats:write", "scans:read", "scans:read", "nope"])).toEqual(["scans:read", "threats:write"]);
  });
});
