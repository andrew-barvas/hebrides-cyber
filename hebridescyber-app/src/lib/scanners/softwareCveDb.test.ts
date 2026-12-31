import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { checkSoftwareCveDb, checkWordPressCoreCves, checkNvdCpeVulnerabilities, softwareCveCandidates } from "./softwareCveDb";
import type { RiskyTech } from "./fingerprint";

function risky(overrides: Partial<RiskyTech>): RiskyTech {
  return { name: "PHP", version: "7.4.0", reason: "test", ...overrides };
}

function nvdResponse(cves: Array<{ id: string; score: number; description?: string; kev?: boolean }>) {
  return {
    ok: true,
    json: async () => ({
      vulnerabilities: cves.map((c) => ({
        cve: {
          id: c.id,
          ...(c.kev ? { cisaExploitAdd: "2024-06-12" } : {}),
          descriptions: [{ lang: "en", value: c.description ?? "test description" }],
          metrics: {
            cvssMetricV31: [{ cvssData: { baseScore: c.score } }],
          },
        },
      })),
    }),
  };
}

describe("softwareCveDb", () => {
  beforeEach(() => {
    delete process.env.WPSCAN_API_TOKEN;
    vi.stubGlobal("fetch", vi.fn());
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  describe("checkSoftwareCveDb", () => {
    it("returns not_applicable for an empty riskySoftware list", async () => {
      const result = await checkSoftwareCveDb([]);
      expect(result.status).toBe("not_applicable");
    });

    it("returns not_applicable when riskySoftware has no WordPress/PHP/Apache entries", async () => {
      const result = await checkSoftwareCveDb([risky({ name: "jQuery", version: "2.1.0" })]);
      expect(result.status).toBe("not_applicable");
    });

    it("reports not_configured, never a clean check, when a WordPress entry is present but WPSCAN_API_TOKEN is unset", async () => {
      delete process.env.WPSCAN_API_TOKEN;
      const result = await checkSoftwareCveDb([risky({ name: "WordPress", version: "5.4" })]);
      expect(result.status).toBe("not_configured");
    });

    it("reports error, not a clean check, when every NVD lookup fails (rule 7)", async () => {
      vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false, status: 403 }));
      const result = await checkSoftwareCveDb([
        risky({ name: "PHP", version: "7.4.0" }),
        risky({ name: "Apache", version: "2.2.0" }),
      ]);
      expect(result.status).toBe("error");
      if (result.status === "error") expect(result.note).toContain("PHP 7.4.0");
    });

    it("sends NVD_API_KEY when it is set", async () => {
      process.env.NVD_API_KEY = "nvd-test-key";
      const mockFetch = vi.fn().mockResolvedValue(nvdResponse([]));
      vi.stubGlobal("fetch", mockFetch);
      await checkNvdCpeVulnerabilities("php", "php", "7.4.0", "PHP");
      expect(mockFetch.mock.calls[0][1].headers.apiKey).toBe("nvd-test-key");
      delete process.env.NVD_API_KEY;
    });

    it("produces one bundled Finding with both cveIds for a PHP entry with two mocked NVD CVEs", async () => {
      const mockFetch = vi.fn().mockResolvedValue(
        nvdResponse([
          { id: "CVE-2021-0001", score: 5.0 },
          { id: "CVE-2021-0002", score: 6.0 },
        ])
      );
      vi.stubGlobal("fetch", mockFetch);

      const result = await checkSoftwareCveDb([risky({ name: "PHP", version: "7.4.0" })]);
      expect(result.status).toBe("checked");
      if (result.status === "checked") {
        expect(result.findings).toHaveLength(1);
        expect(result.findings[0].cveIds).toEqual(
          expect.arrayContaining(["CVE-2021-0001", "CVE-2021-0002"])
        );
        expect(result.findings[0].cveIds).toHaveLength(2);
        expect(result.findings[0].checkId).toBe("softwareCveDb.nvdCpe:php-php:7.4.0");
      }
    });

    it("keeps findings from other items when one lookup fails, but reports partial (Promise.allSettled)", async () => {
      const mockFetch = vi.fn().mockImplementation(async (url: string) => {
        if (url.includes("php")) {
          throw new Error("network error");
        }
        return nvdResponse([{ id: "CVE-2022-9999", score: 8.0 }]);
      });
      vi.stubGlobal("fetch", mockFetch);

      const result = await checkSoftwareCveDb([
        risky({ name: "PHP", version: "7.4.0" }),
        risky({ name: "Apache", version: "2.2.0" }),
      ]);

      expect(result.status).toBe("partial");
      if (result.status === "partial") {
        expect(result.findings).toHaveLength(1);
        expect(result.findings[0].checkId).toBe("softwareCveDb.nvdCpe:apache-http_server:2.2.0");
        expect(result.note).toContain("PHP 7.4.0");
      }
    });

    it("skips entries with no detected version", async () => {
      const result = await checkSoftwareCveDb([risky({ name: "PHP", version: "" })]);
      // version === "" is falsy, so no task is scheduled for it.
      expect(result.status).toBe("not_applicable");
    });
  });

  // Measured against NVD on 2026-12-31 for Apache 2.4.52: 94 results without
  // isVulnerable, 12 of them flaws in other products that merely run on Apache;
  // and a page of 50 left out 44 of the 82 real ones.
  describe("what it asks NVD for", () => {
    it("asks only for flaws in this product, and for all of them", async () => {
      const mockFetch = vi.fn().mockResolvedValue(nvdResponse([]));
      vi.stubGlobal("fetch", mockFetch);
      await checkNvdCpeVulnerabilities("apache", "http_server", "2.2.15", "Apache");
      const url = new URL(mockFetch.mock.calls[0][0]);
      expect(url.searchParams.get("cpeName")).toBe("cpe:2.3:a:apache:http_server:2.2.15:*:*:*:*:*:*:*");
      expect(url.searchParams.has("isVulnerable")).toBe(true);
      expect(Number(url.searchParams.get("resultsPerPage"))).toBe(2000);
    });

    it("counts every flaw but lists the worst, known-exploited ones first", async () => {
      const many = Array.from({ length: 60 }, (_, i) => ({ id: `CVE-2020-${1000 + i}`, score: 8 }));
      vi.stubGlobal("fetch", vi.fn().mockResolvedValue(nvdResponse([...many, { id: "CVE-2024-4577", score: 7.1, kev: true }, { id: "CVE-2023-9999", score: 9.8 }])));
      const [finding] = (await checkNvdCpeVulnerabilities("php", "php", "7.4.0", "PHP"))!;
      expect(finding.title).toBe("62 known CVE(s) for PHP 7.4.0");
      expect(finding.cveIds?.slice(0, 2)).toEqual(["CVE-2024-4577", "CVE-2023-9999"]);
      expect(finding.severity).toBe("critical");
      expect(finding.detail).toContain("Highest CVSS score: 9.8");
    });
  });

  // Ubuntu, Debian and others fix flaws without changing the version number, so
  // the version alone isn't proof. serviceCve.ts and endOfLife.ts already say so.
  describe("a version packaged by a Linux distribution", () => {
    it("is reported as something to confirm, not as a critical flaw", async () => {
      vi.stubGlobal("fetch", vi.fn().mockResolvedValue(nvdResponse([{ id: "CVE-2024-4577", score: 9.8 }])));
      const result = await checkSoftwareCveDb([risky({ version: "7.4.3", packagedBy: "Ubuntu" })]);
      if (result.status !== "checked") throw new Error(result.status);
      expect(result.findings[0]).toMatchObject({ severity: "low", checkId: "softwareCveDb.nvdCpe:php-php:7.4.3", metadata: { packagedBy: "Ubuntu" } });
      expect(result.findings[0].detail).toMatch(/Ubuntu.*without changing the version number.*may already be fixed/);
    });

    it("keeps its full severity when no distribution is named", async () => {
      vi.stubGlobal("fetch", vi.fn().mockResolvedValue(nvdResponse([{ id: "CVE-2024-4577", score: 9.8 }])));
      const result = await checkSoftwareCveDb([risky({ version: "7.4.3" })]);
      if (result.status !== "checked") throw new Error(result.status);
      expect(result.findings[0].severity).toBe("critical");
      expect(result.findings[0].metadata).toBeUndefined();
    });
  });

  describe("severity bundling", () => {
    it("returns critical when any CVSS score >= 9", async () => {
      vi.stubGlobal(
        "fetch",
        vi.fn().mockResolvedValue(
          nvdResponse([
            { id: "CVE-2020-0001", score: 5.0 },
            { id: "CVE-2020-0002", score: 9.8 },
          ])
        )
      );
      const findings = await checkNvdCpeVulnerabilities("apache", "http_server", "2.2.0", "Apache");
      expect(findings).toHaveLength(1);
      expect(findings?.[0]?.severity).toBe("critical");
    });

    it("returns high when the max CVSS score is >= 7 and < 9", async () => {
      vi.stubGlobal(
        "fetch",
        vi.fn().mockResolvedValue(nvdResponse([{ id: "CVE-2020-0003", score: 7.5 }]))
      );
      const findings = await checkNvdCpeVulnerabilities("php", "php", "7.4.0", "PHP");
      expect(findings).toHaveLength(1);
      expect(findings?.[0]?.severity).toBe("high");
    });

    it("returns medium when the max CVSS score is below 7", async () => {
      vi.stubGlobal(
        "fetch",
        vi.fn().mockResolvedValue(nvdResponse([{ id: "CVE-2020-0004", score: 4.3 }]))
      );
      const findings = await checkNvdCpeVulnerabilities("php", "php", "7.4.0", "PHP");
      expect(findings).toHaveLength(1);
      expect(findings?.[0]?.severity).toBe("medium");
    });

    it("returns no findings when NVD returns nothing", async () => {
      vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, json: async () => ({ vulnerabilities: [] }) }));
      const findings = await checkNvdCpeVulnerabilities("apache", "http_server", "2.4.49", "Apache");
      expect(findings).toEqual([]);
    });

    it("returns null (couldn't look), not [], when the NVD request fails", async () => {
      vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false, status: 503 }));
      const findings = await checkNvdCpeVulnerabilities("apache", "http_server", "2.4.49", "Apache");
      expect(findings).toBeNull();
    });
  });

  describe("checkWordPressCoreCves", () => {
    it("returns null without calling WPScan when WPSCAN_API_TOKEN is not set", async () => {
      delete process.env.WPSCAN_API_TOKEN;
      const fetchSpy = vi.fn();
      vi.stubGlobal("fetch", fetchSpy);

      const findings = await checkWordPressCoreCves("5.4");
      expect(findings).toBeNull();
      expect(fetchSpy).not.toHaveBeenCalled();
    });

    it("returns null when WPScan fails", async () => {
      process.env.WPSCAN_API_TOKEN = "test-token";
      vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: false, status: 429 }));
      expect(await checkWordPressCoreCves("5.4")).toBeNull();
      delete process.env.WPSCAN_API_TOKEN;
    });

    it("returns a Finding per applicable vulnerability when WPSCAN_API_TOKEN is set", async () => {
      process.env.WPSCAN_API_TOKEN = "test-token";
      vi.stubGlobal(
        "fetch",
        vi.fn().mockResolvedValue({
          ok: true,
          json: async () => ({
            "5.4": {
              vulnerabilities: [
                {
                  id: 12345,
                  title: "Core XSS vulnerability",
                  fixed_in: "5.4.2",
                  vuln_type: "XSS",
                  references: { cve: ["2021-1234"] },
                },
              ],
            },
          }),
        })
      );

      const findings = await checkWordPressCoreCves("5.4");
      expect(findings).toHaveLength(1);
      expect(findings?.[0]?.cveIds).toEqual(["CVE-2021-1234"]);
      expect(findings?.[0]?.checkId).toBe("softwareCveDb.wordpressCore:12345");

      delete process.env.WPSCAN_API_TOKEN;
    });

    it("skips vulnerabilities that don't apply to the installed version", async () => {
      process.env.WPSCAN_API_TOKEN = "test-token";
      vi.stubGlobal(
        "fetch",
        vi.fn().mockResolvedValue({
          ok: true,
          json: async () => ({
            "6.5": {
              vulnerabilities: [
                {
                  id: 1,
                  title: "Old fixed issue",
                  fixed_in: "6.0",
                  vuln_type: "XSS",
                  references: { cve: [] },
                },
              ],
            },
          }),
        })
      );

      // Installed version 6.5 is newer than fixed_in 6.0, so this shouldn't apply.
      const findings = await checkWordPressCoreCves("6.5");
      expect(findings).toEqual([]);

      delete process.env.WPSCAN_API_TOKEN;
    });
  });
});

describe("softwareCveCandidates (audit 2026-11 M4)", () => {
  const eolItem = (tech: string, label: string, version: string, state: "unsupported" | "approaching", eolDate: string | null = "2025-12-31") =>
    state === "unsupported"
      ? { tech, label, product: tech.toLowerCase(), kind: "platform" as const, version, packagedBy: null, state, cycle: version.split(".").slice(0, 2).join("."), eolDate, daysOverdue: 30 }
      : { tech, label, product: tech.toLowerCase(), kind: "platform" as const, version, packagedBy: null, state, cycle: version.split(".").slice(0, 2).join("."), eolDate: "2027-01-31", daysLeft: 60 };
  const hand: RiskyTech[] = [{ name: "WordPress", version: "5.9", reason: "WordPress < 6.x is out of active security support" }];

  it("adds an end-of-life PHP or Apache version the hand-set table misses", () => {
    const out = softwareCveCandidates(hand, {
      status: "checked",
      evaluated: ["PHP", "Apache"],
      items: [eolItem("PHP", "PHP", "8.1.2", "unsupported"), eolItem("Apache", "Apache HTTP Server", "2.2.34", "unsupported", null)],
    });
    expect(out).toEqual([
      hand[0],
      { name: "PHP", version: "8.1.2", reason: "PHP 8.1 reached its end of life on 2025-12-31 and no longer gets security fixes." },
      { name: "Apache", version: "2.2.34", reason: "Apache HTTP Server 2.2 reached its end of life and no longer gets security fixes." },
    ]);
  });

  it("carries over the distribution that packaged the version", () => {
    const out = softwareCveCandidates([], { status: "checked", evaluated: ["PHP"], items: [{ ...eolItem("PHP", "PHP", "8.1.2", "unsupported"), packagedBy: "Ubuntu" }] });
    expect(out[0]).toMatchObject({ name: "PHP", packagedBy: "Ubuntu" });
  });

  it("ignores versions still in support, families it can't look up, and ones already listed", () => {
    const out = softwareCveCandidates([...hand, { name: "PHP", version: "7.4.3", reason: "PHP < 8.0 is end-of-life" }], {
      status: "checked",
      evaluated: ["PHP", "Nginx", "jQuery"],
      items: [eolItem("PHP", "PHP", "7.4.3", "unsupported"), eolItem("Nginx", "nginx", "1.18.0", "unsupported"), eolItem("Apache", "Apache HTTP Server", "2.4.58", "approaching")],
    });
    expect(out.map((r) => `${r.name} ${r.version}`)).toEqual(["WordPress 5.9", "PHP 7.4.3"]);
  });

  it("falls back to the hand-set list when the end-of-life check didn't run", () => {
    expect(softwareCveCandidates(hand, null)).toEqual(hand);
    expect(softwareCveCandidates(hand, { status: "error", note: "endoflife.date down" })).toEqual(hand);
    expect(softwareCveCandidates([], { status: "not_applicable", note: "nothing versioned" })).toEqual([]);
  });
});
