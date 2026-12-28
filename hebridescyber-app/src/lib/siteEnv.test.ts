import { describe, it, expect, vi, afterEach } from "vitest";
import { isStagingSite, showsDeveloperHints } from "./siteEnv";

describe("siteEnv", () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it("the live site is neither staging nor shows developer hints", () => {
    vi.stubEnv("NODE_ENV", "production");
    vi.stubEnv("NEXT_PUBLIC_SITE_ENV", "");
    expect(isStagingSite()).toBe(false);
    expect(showsDeveloperHints()).toBe(false);
  });

  it("staging is marked only by the exact value", () => {
    vi.stubEnv("NODE_ENV", "production");
    vi.stubEnv("NEXT_PUBLIC_SITE_ENV", "staging");
    expect(isStagingSite()).toBe(true);
    expect(showsDeveloperHints()).toBe(true);
    vi.stubEnv("NEXT_PUBLIC_SITE_ENV", "production");
    expect(isStagingSite()).toBe(false);
    expect(showsDeveloperHints()).toBe(false);
  });

  it("a local dev server shows developer hints without being staging", () => {
    vi.stubEnv("NODE_ENV", "development");
    vi.stubEnv("NEXT_PUBLIC_SITE_ENV", "");
    expect(isStagingSite()).toBe(false);
    expect(showsDeveloperHints()).toBe(true);
  });
});
