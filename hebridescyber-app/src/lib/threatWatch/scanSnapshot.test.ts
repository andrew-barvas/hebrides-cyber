import { describe, expect, it } from "vitest";
import type { Assessment } from "./engine";
import {
  MAX_SCAN_THREATS,
  SCAN_NOTHING_MATCHED,
  buildScanThreatWatch,
  describeScanAsset,
  emptyScanThreatWatch,
  readScanThreatWatch,
  relatedFindingIds,
  toApiThreatWatch,
  type ScanThreatAsset,
  type ScanThreatMeta,
} from "./scanSnapshot";
import type { ScanThreatView } from "./scanAssess";

const AT = "2026-12-15T09:00:00.000Z";

const assessment = (over: Partial<Assessment> & Pick<Assessment, "assetKey" | "verdict" | "reason">): Assessment => ({
  assetKind: "web_host",
  confidence: "medium",
  fixEvidence: false,
  evidence: { source: "web_scan", observed: { product: "IIS", version: "10.0" }, ruleId: "r1", catalogueVersion: 1, observedAt: AT },
  evidenceHash: "h",
  ...over,
});

const view = (threats: ScanThreatView["threats"], serviceScanFailed = false): ScanThreatView => ({ threats, serviceScanFailed });
const meta = (entries: Array<[string, ScanThreatMeta]>) => new Map(entries);

describe("buildScanThreatWatch", () => {
  it("lists threats with an Exposed, Possibly or Couldn't check answer, strongest first", () => {
    const tw = buildScanThreatWatch(
      view([
        { threatId: "a", slug: "medium-possibly", version: 1, assessments: [assessment({ assetKey: "h", verdict: "possibly_exposed", reason: "version_unknown" })] },
        { threatId: "b", slug: "not-seen", version: 1, assessments: [assessment({ assetKey: "h", verdict: "not_seen", reason: "not_seen" })] },
        {
          threatId: "c",
          slug: "high-exposed",
          version: 3,
          assessments: [
            assessment({ assetKey: "h:443/tcp", assetKind: "service", verdict: "possibly_exposed", reason: "version_unknown" }),
            assessment({ assetKey: "h", verdict: "exposed", reason: "version_in_range", confidence: "high" }),
            assessment({ assetKey: "h:80/tcp", assetKind: "service", verdict: "not_seen", reason: "version_outside_range" }),
          ],
        },
        { threatId: "d", slug: "critical-possibly", version: 1, assessments: [assessment({ assetKey: "h", verdict: "possibly_exposed", reason: "version_unknown" })] },
        { threatId: "e", slug: "unknown-threat", version: 1, assessments: [assessment({ assetKey: "h", verdict: "exposed", reason: "version_in_range" })] },
      ]),
      meta([
        ["a", { name: "Medium one", severity: "medium", cves: [] }],
        ["b", { name: "Not seen one", severity: "critical", cves: [] }],
        ["c", { name: "High one", severity: "high", cves: ["CVE-2026-0001"] }],
        ["d", { name: "Critical one", severity: "critical", cves: [] }],
      ]),
      new Map([["c", true]]),
      AT
    );
    expect(tw).toMatchObject({ schema: 1, status: "checked", evaluatedAt: AT, threatsChecked: 5, serviceScanFailed: false, truncated: false });
    expect(tw.items.map((i) => i.slug)).toEqual(["high-exposed", "critical-possibly", "medium-possibly"]);
    const high = tw.items[0];
    expect(high).toMatchObject({ verdict: "exposed", kev: true, version: 3, cves: ["CVE-2026-0001"] });
    expect(high.assets.map((a) => a.key)).toEqual(["h", "h:443/tcp"]);
    expect(high.assets[0]).toMatchObject({ product: "IIS", version: "10.0", confidence: "high" });
    expect(tw.items[1].kev).toBe(false);
  });

  it("leaves KEV unknown when it couldn't be read, and carries a failed service scan", () => {
    const tw = buildScanThreatWatch(
      view([{ threatId: "a", slug: "a", version: 1, assessments: [assessment({ assetKey: "h", verdict: "error", reason: "source_failed", evidence: { source: "web_scan", observed: { note: "the scan couldn't read the site" }, ruleId: null, catalogueVersion: 1, observedAt: AT } })] }], true),
      meta([["a", { name: "A", severity: "high", cves: [] }]]),
      null,
      AT
    );
    expect(tw.serviceScanFailed).toBe(true);
    expect(tw.items[0]).toMatchObject({ kev: null, verdict: "error" });
    expect(tw.items[0].assets[0].note).toBe("the scan couldn't read the site");
  });

  it("keeps at most MAX_SCAN_THREATS and says so", () => {
    const threats = Array.from({ length: MAX_SCAN_THREATS + 2 }, (_, i) => ({
      threatId: `t${i}`,
      slug: `t${i}`,
      version: 1,
      assessments: [assessment({ assetKey: "h", verdict: "possibly_exposed", reason: "version_unknown" })],
    }));
    const tw = buildScanThreatWatch(view(threats), meta(threats.map((t) => [t.threatId, { name: t.slug, severity: "high", cves: [] }])), new Map(), AT);
    expect(tw.items).toHaveLength(MAX_SCAN_THREATS);
    expect(tw.truncated).toBe(true);
  });
});

describe("readScanThreatWatch", () => {
  it("reads back what was stored", () => {
    const tw = buildScanThreatWatch(
      view([{ threatId: "a", slug: "a", version: 1, assessments: [assessment({ assetKey: "h", verdict: "exposed", reason: "version_in_range" })] }]),
      meta([["a", { name: "A", severity: "high", cves: ["CVE-1"] }]]),
      new Map(),
      AT
    );
    expect(readScanThreatWatch(JSON.parse(JSON.stringify(tw)))).toEqual(tw);
    expect(readScanThreatWatch(emptyScanThreatWatch("off", AT))).toMatchObject({ status: "off", items: [] });
  });

  it("is null for a scan from before it, or anything it can't read", () => {
    for (const v of [undefined, null, "x", 3, {}, { schema: 2, status: "checked", evaluatedAt: AT }, { schema: 1, status: "maybe", evaluatedAt: AT }, { schema: 1, status: "checked" }]) {
      expect(readScanThreatWatch(v)).toBeNull();
    }
  });

  it("drops items and assets that don't parse rather than trusting them", () => {
    const tw = readScanThreatWatch({
      schema: 1,
      status: "checked",
      evaluatedAt: AT,
      threatsChecked: -4,
      items: [
        { threatId: "a", slug: "a", name: "A", severity: "high", verdict: "exposed", assets: [{ kind: "web_host", key: "h", verdict: "exposed", confidence: "high", reason: "version_in_range" }, { kind: "planet", key: "x" }], cves: ["CVE-1", 7] },
        { threatId: "b", slug: "b", name: "B", severity: "apocalyptic", verdict: "exposed", assets: [] },
        { threatId: "c", slug: "c", name: "C", severity: "high", verdict: "exposed", assets: [{ kind: "web_host", key: "h", verdict: "exposed", confidence: "high", reason: "made_up" }] },
        "junk",
      ],
    });
    expect(tw?.threatsChecked).toBe(0);
    expect(tw?.items.map((i) => i.slug)).toEqual(["a"]);
    expect(tw?.items[0].assets).toHaveLength(1);
    expect(tw?.items[0].cves).toEqual(["CVE-1"]);
    expect(tw?.items[0].kev).toBeNull();
  });
});

describe("words", () => {
  const asset = (over: Partial<ScanThreatAsset>): ScanThreatAsset => ({
    kind: "web_host", key: "h", verdict: "possibly_exposed", confidence: "low", reason: "version_unknown",
    product: "IIS", version: null, packagedBy: null, note: null, feature: null, ...over,
  });

  it("uses the live board's words", () => {
    expect(describeScanAsset(asset({}))).toEqual({
      kindLabel: "Website",
      verdictLabel: "Possibly exposed",
      confidenceLabel: "Low",
      reasonText: expect.stringContaining("We can see IIS, but not which version"),
      confidenceText: "Only the product name was visible in the website's response.",
    });
    expect(describeScanAsset(asset({ kind: "service", confidence: "medium" })).confidenceText).toContain("the service's banner");
    expect(describeScanAsset(asset({ verdict: "error", reason: "source_failed", note: "nmap timed out" }))).toMatchObject({
      verdictLabel: "Couldn't check",
      reasonText: "Couldn't check: nmap timed out.",
      confidenceText: "We couldn't read the evidence this time.",
    });
  });

  it("never calls a site safe", () => {
    expect(SCAN_NOTHING_MATCHED).toContain("isn't proof");
    expect(SCAN_NOTHING_MATCHED.toLowerCase()).not.toContain("safe");
  });
});

describe("relatedFindingIds and the API block", () => {
  const findings = [
    { checkId: "fp.iis", cveIds: ["cve-2026-0001"], title: "IIS" },
    { checkId: "fp.php", cveIds: ["CVE-2026-9999"], title: "PHP" },
    { checkId: undefined, cveIds: ["CVE-2026-0001"], title: "untagged" },
    { checkId: "hdr.hsts", title: "HSTS" },
  ];

  it("links a threat to the findings that share a CVE, case-insensitively", () => {
    expect(relatedFindingIds({ cves: ["CVE-2026-0001"] }, findings)).toEqual(["fp.iis"]);
    expect(relatedFindingIds({ cves: [] }, findings)).toEqual([]);
  });

  it("builds the snake_case block with a www link to the threat", () => {
    const tw = buildScanThreatWatch(
      view([{ threatId: "a", slug: "nemes iis", version: 2, assessments: [assessment({ assetKey: "h", verdict: "exposed", reason: "version_in_range" })] }]),
      meta([["a", { name: "NemesIIS", severity: "critical", cves: ["CVE-2026-0001"] }]]),
      new Map([["a", true]]),
      AT
    );
    const api = toApiThreatWatch(tw, findings, "https://www.hebridescyber.co.uk/");
    expect(api).toMatchObject({ status: "checked", evaluated_at: AT, threats_checked: 1, service_scan_failed: false, truncated: false });
    expect(api.items[0]).toMatchObject({
      slug: "nemes iis",
      kev: true,
      verdict: "exposed",
      url: "https://www.hebridescyber.co.uk/dashboard/threats/nemes%20iis",
      related_finding_check_ids: ["fp.iis"],
      cve_ids: ["CVE-2026-0001"],
    });
    expect(api.items[0].assets[0]).toMatchObject({ key: "h", reason: "version_in_range", reason_text: expect.stringContaining("IIS 10.0") });
  });
});
