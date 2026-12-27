// @vitest-environment node
import { describe, expect, it } from "vitest";
import { advisoryVersions, csafDocument, csafFile, slugFromCsafFile } from "./csaf";
import type { PublicAdvisory } from "./publicAdvisories";
import { memoryDb } from "./testDb";

const advisory = (over: Partial<PublicAdvisory> = {}) =>
  ({
    slug: "nemesiis", name: "NemesIIS", severity: "critical", summary: "A flaw in Windows web servers.", affectedText: "Windows Server 2016 and later.", fixText: "Install the December updates.", mitigationText: "Limit who can reach the server.",
    disclosedAt: "2026-12-08", publishedAt: "2026-12-10T09:00:00Z", versionPublishedAt: "2026-12-12T10:00:00Z", version: 2,
    cves: [{ cveId: "CVE-2026-142748", kevDateAdded: "2026-12-09", epss: 0.99 }],
    guidance: { fix: [{ text: "Restart each server.", linkUrl: null }], afterPatch: [{ text: "Check the logs.", linkUrl: null }] },
    sources: [{ kind: "vendor", url: "https://msrc.microsoft.com/x", title: "Microsoft's guide", retrievedAt: null }], checks: [], status: "published", retiredAt: null, ...over,
  }) as unknown as PublicAdvisory;
const VERSIONS = [{ version: 1, publishedAt: "2026-12-10T09:00:00+00:00" }, { version: 2, publishedAt: "2026-12-12T10:00:00+00:00" }];

describe("an advisory in CSAF", () => {
  it("says what the published version says", () => {
    const { document: d, vulnerabilities } = csafDocument(advisory(), VERSIONS);
    expect(d).toMatchObject({ category: "csaf_base", csaf_version: "2.0", title: "NemesIIS", publisher: { category: "other", name: "Hebrides Cyber", namespace: "https://www.hebridescyber.co.uk" } });
    expect(d.tracking).toEqual({
      id: "hc-nemesiis", status: "final", version: "2", initial_release_date: "2026-12-10T09:00:00.000Z", current_release_date: "2026-12-12T10:00:00.000Z",
      revision_history: [{ number: "1", date: "2026-12-10T09:00:00.000Z", summary: "First published." }, { number: "2", date: "2026-12-12T10:00:00.000Z", summary: "Updated." }],
    });
    expect(vulnerabilities?.[0]).toMatchObject({ cve: "CVE-2026-142748" });
    expect(vulnerabilities?.[0].remediations?.map((r) => [r.category, r.details])).toEqual([["vendor_fix", "Install the December updates."], ["vendor_fix", "Restart each server."], ["mitigation", "Limit who can reach the server."]]);
  });

  it("leaves out what changes between versions, and points to the page for it", () => {
    const text = JSON.stringify(csafDocument(advisory(), VERSIONS));
    expect(text).not.toContain("0.99");
    expect(text).not.toContain("2026-12-09");
    expect(text).toContain("The current position is at https://www.hebridescyber.co.uk/threats/nemesiis");
  });

  it("has no empty text or lists, which the format forbids", () => {
    const bare = csafDocument(advisory({ cves: [], affectedText: " ", fixText: "", mitigationText: null, guidance: { fix: [], afterPatch: [] }, sources: [] }), VERSIONS);
    expect(bare).not.toHaveProperty("vulnerabilities");
    expect(JSON.stringify(bare)).not.toMatch(/:""|:\[\]/);
    expect(csafDocument(advisory({ fixText: "", mitigationText: null, guidance: { fix: [], afterPatch: [] } }), VERSIONS).vulnerabilities?.[0]).not.toHaveProperty("remediations");
  });

  it("refuses to publish a history with a gap", () => {
    expect(() => csafDocument(advisory(), VERSIONS.slice(1))).toThrow(/incomplete/);
    expect(() => csafDocument(advisory({ version: 3 }), VERSIONS)).toThrow(/incomplete/);
  });

  it("names the file after the id, and reads only names it would write", () => {
    expect(slugFromCsafFile(csafFile("nemesiis"))).toBe("nemesiis");
    for (const f of ["nemesiis.json", "hc-NemesIIS.json", "hc-../x.json", "hc-x", "hc-a.json"]) expect(slugFromCsafFile(f), f).toBeNull();
  });

  it("reads every version in order, and throws rather than lose one", async () => {
    const db = memoryDb({ threats: [{ id: "t1", slug: "nemesiis" }], threat_versions: [{ threat_id: "t1", version: 2, published_at: "b" }, { threat_id: "t1", version: 1, published_at: "a" }, { threat_id: "t2", version: 1, published_at: "z" }] });
    expect(await advisoryVersions(db.client, "nemesiis")).toEqual([{ version: 1, publishedAt: "a" }, { version: 2, publishedAt: "b" }]);
    db.fail({ table: "threat_versions", op: "select", message: "down" });
    await expect(advisoryVersions(db.client, "nemesiis")).rejects.toThrow("down");
    await expect(advisoryVersions(db.client, "unknown")).rejects.toThrow("no such advisory");
  });
});
