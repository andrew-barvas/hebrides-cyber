import { describe, expect, it } from "vitest";
import { buildCveTechRanges, type NvdCveRecord } from "../emergingThreats";
import { assessServiceObservation, hostInventory, matchStoredHost, recheckVerdict, serviceObservations, type StoredResults } from "./match";

const service = (over: Record<string, unknown> = {}) => ({
  port: 22,
  protocol: "tcp",
  service: "ssh",
  product: "OpenSSH",
  version: "8.9p1",
  cpe: "cpe:/a:openbsd:openssh:8.9p1",
  packagedBy: null,
  state: "checked",
  matches: [],
  undetermined: [],
  eol: { state: "not_tracked" },
  ...over,
});

const results = (services: unknown[], status = "completed", fingerprint: unknown = { status: "checked", technologies: [], riskySoftware: [] }): StoredResults =>
  ({
    fingerprint,
    extended: { networkExposure: { status, host: "shop.test", ports: [], serviceCves: { status: "checked", services, indexedThrough: null } } },
  }) as StoredResults;

// An OpenSSH CVE NVD files as "before 9.8" (cpe 2.3, as NVD's API writes it).
const opensshCve: NvdCveRecord = {
  id: "CVE-2099-1001",
  configurations: [
    { nodes: [{ operator: "OR", cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", versionEndExcluding: "9.8" }] }] },
  ],
};

// An nginx CVE filed under NVD's newer f5:nginx name.
const nginxCve: NvdCveRecord = {
  id: "CVE-2099-1002",
  configurations: [
    { nodes: [{ operator: "OR", cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", versionStartIncluding: "1.20.0", versionEndExcluding: "1.25.4" }] }] },
  ],
};

describe("serviceObservations", () => {
  it("turns each stored service with an application CPE into a version observation", () => {
    const obs = serviceObservations(results([service()]));
    expect(obs).toEqual([
      expect.objectContaining({
        observation: expect.objectContaining({ tech: "svc:a:openbsd:openssh", version: "8.9p1", packagedBy: null }),
        label: "OpenSSH (port 22)",
        cpeKeys: ["a:openbsd:openssh"],
      }),
    ]);
  });

  it("adds the NVD name for a product nmap names differently", () => {
    const [nginx] = serviceObservations(results([service({ port: 443, product: "nginx", version: "1.24.0", cpe: "cpe:/a:igor_sysoev:nginx:1.24.0" })]));
    expect(nginx.cpeKeys).toEqual(["a:igor_sysoev:nginx", "a:f5:nginx"]);
  });

  it("keeps a service without a version as version-unknown evidence, and skips one without a CPE", () => {
    const obs = serviceObservations(results([service({ version: null }), service({ port: 25, cpe: null, product: "Postfix" })]));
    expect(obs).toHaveLength(1);
    expect(obs[0].observation.version).toBeNull();
  });

  it("reads nothing from a scan without the network-exposure tool, or from malformed input", () => {
    expect(serviceObservations({} as StoredResults)).toEqual([]);
    expect(serviceObservations(null)).toEqual([]);
    expect(serviceObservations(results([{ port: "x" }, null, 7]))).toEqual([]);
  });
});

describe("matchStoredHost", () => {
  it("matches a KEV CVE against a stored service version", () => {
    const inv = hostInventory(results([service()]));
    const [m] = matchStoredHost(inv, [{ cveId: "CVE-2099-1001", nvd: opensshCve, osv: [] }]);
    expect(m.match).toMatchObject({ cveId: "CVE-2099-1001", tier: "affected", reason: "version_in_range", product: "OpenSSH (port 22)", detectedVersion: "8.9p1" });
    expect(m.tech).toBe("svc:a:openbsd:openssh");
    expect(m.ranges).toEqual([{ source: "nvd", endExcluding: "9.8" }]);
  });

  it("matches through an nmap-to-NVD product alias", () => {
    const inv = hostInventory(results([service({ port: 443, product: "nginx", version: "1.24.0", cpe: "cpe:/a:igor_sysoev:nginx:1.24.0" })]));
    const [m] = matchStoredHost(inv, [{ cveId: "CVE-2099-1002", nvd: nginxCve, osv: [] }]);
    expect(m.match.tier).toBe("affected");
  });

  it("does not match a patched service version", () => {
    const inv = hostInventory(results([service({ version: "9.8p1", cpe: "cpe:/a:openbsd:openssh:9.8p1" })]));
    expect(matchStoredHost(inv, [{ cveId: "CVE-2099-1001", nvd: opensshCve, osv: [] }])).toEqual([]);
  });

  it("treats a distribution-packaged service as possibly affected (fixes are backported)", () => {
    const inv = hostInventory(results([service({ packagedBy: "Ubuntu" })]));
    const [m] = matchStoredHost(inv, [{ cveId: "CVE-2099-1001", nvd: opensshCve, osv: [] }]);
    expect(m.match).toMatchObject({ tier: "possibly_affected", reason: "distro_packaged" });
  });

  it("still matches website technology from the fingerprint", () => {
    const fp = { status: "checked", technologies: [{ name: "Nginx", category: "server", version: "1.24.0" }], riskySoftware: [] };
    const inv = hostInventory(results([], "not_applicable", fp));
    const [m] = matchStoredHost(inv, [{ cveId: "CVE-2099-1002", nvd: nginxCve, osv: [] }]);
    expect(m.tech).toBe("Nginx");
    expect(m.match.product).toBe("nginx");
  });
});

describe("recheckVerdict", () => {
  const ranges = buildCveTechRanges("CVE-2099-1001", opensshCve, [], new Map([["a:openbsd:openssh", ["svc:a:openbsd:openssh"]]])).byTech.get("svc:a:openbsd:openssh")!;

  it("confirms a service still running an affected version", () => {
    const v = recheckVerdict(results([service()]), "svc:a:openbsd:openssh", ranges);
    expect(v).toMatchObject({ status: "confirmed", tier: "affected", detectedVersion: "8.9p1" });
  });

  it("clears a service upgraded out of the range", () => {
    expect(recheckVerdict(results([service({ version: "9.8p1" })]), "svc:a:openbsd:openssh", ranges)).toEqual({ status: "cleared" });
  });

  it("clears a service that is no longer exposed when the port check completed", () => {
    expect(recheckVerdict(results([]), "svc:a:openbsd:openssh", ranges)).toEqual({ status: "cleared" });
  });

  it("is unverified, never clean, when the port check did not complete", () => {
    expect(recheckVerdict(results([], "error"), "svc:a:openbsd:openssh", ranges).status).toBe("unverified");
    expect(recheckVerdict(results([], "not_applicable"), "svc:a:openbsd:openssh", ranges).status).toBe("unverified");
    expect(recheckVerdict({} as StoredResults, "svc:a:openbsd:openssh", ranges).status).toBe("unverified");
    expect(recheckVerdict(null, "svc:a:openbsd:openssh", ranges).status).toBe("unverified");
  });

  it("is unverified when the stored ranges are missing", () => {
    expect(recheckVerdict(results([service()]), "svc:a:openbsd:openssh", []).status).toBe("unverified");
  });

  it("re-checks website technology against the fingerprint, and needs it to have run", () => {
    const nginxRanges = [{ source: "nvd" as const, startIncluding: "1.20.0", endExcluding: "1.25.4" }];
    const fp = (version: string) => ({ status: "checked", technologies: [{ name: "Nginx", category: "server", version }], riskySoftware: [] });
    expect(recheckVerdict(results([], "not_applicable", fp("1.24.0")), "Nginx", nginxRanges).status).toBe("confirmed");
    expect(recheckVerdict(results([], "not_applicable", fp("1.25.4")), "Nginx", nginxRanges).status).toBe("cleared");
    expect(recheckVerdict(results([], "not_applicable", { status: "error", note: "timeout" }), "Nginx", nginxRanges).status).toBe("unverified");
  });
});

describe("assessServiceObservation", () => {
  const obs = (version: string | null, packagedBy: string | null = null) => ({ version, packagedBy });

  it("orders portable-suffix versions against every kind of bound", () => {
    expect(assessServiceObservation(obs("8.9p1"), [{ source: "nvd", exact: "8.9p1" }])).toEqual({ tier: "affected", reason: "version_in_range" });
    expect(assessServiceObservation(obs("8.9p1"), [{ source: "nvd", exact: "8.8p1" }])).toBeNull();
    expect(assessServiceObservation(obs("8.9p1"), [{ source: "nvd", startIncluding: "8.5", endIncluding: "8.9p1" }])?.tier).toBe("affected");
    expect(assessServiceObservation(obs("8.9p1"), [{ source: "nvd", startExcluding: "8.9p1" }])).toBeNull();
    expect(assessServiceObservation(obs("9.0"), [{ source: "nvd", startExcluding: "8.9p1", endIncluding: "8.9p2" }])).toBeNull();
  });

  it("treats a missing or unorderable version as version unknown", () => {
    expect(assessServiceObservation(obs(null), [{ source: "nvd", endExcluding: "9.8" }])).toEqual({ tier: "possibly_affected", reason: "version_unknown" });
    expect(assessServiceObservation(obs("beta"), [{ source: "nvd", endExcluding: "9.8" }])).toEqual({ tier: "possibly_affected", reason: "version_unknown" });
    expect(assessServiceObservation(obs("8.9p1"), [])).toBeNull();
  });

  it("is possibly affected when a bound can't be compared, or the range is conditional", () => {
    expect(assessServiceObservation(obs("8.9p1"), [{ source: "nvd", endExcluding: "8.9-beta" }])).toEqual({ tier: "possibly_affected", reason: "partial_version" });
    expect(assessServiceObservation(obs("8.9p1"), [{ source: "nvd", endExcluding: "9.8", conditional: true }])).toEqual({ tier: "possibly_affected", reason: "platform_specific" });
    expect(assessServiceObservation(obs("8.9p1"), [{ source: "nvd", endExcluding: "8.9-beta", conditional: true }])).toEqual({ tier: "possibly_affected", reason: "platform_specific" });
  });
});

describe("matchStoredHost, strongest evidence", () => {
  it("prefers an affected service over a version-unknown one on another port", () => {
    const inv = hostInventory(results([service({ port: 2222, version: null }), service()]));
    const [m] = matchStoredHost(inv, [{ cveId: "CVE-2099-1001", nvd: opensshCve, osv: [] }]);
    expect(m.match).toMatchObject({ tier: "affected", product: "OpenSSH (port 22)" });
    // The same product on two ports maps to one technology.
    expect(inv.services.map((s) => s.observation.tech)).toEqual(["svc:a:openbsd:openssh", "svc:a:openbsd:openssh"]);
  });

  it("keeps the first affected match rather than a later weaker one", () => {
    const inv = hostInventory(results([service(), service({ port: 2222, version: null })]));
    const [m] = matchStoredHost(inv, [{ cveId: "CVE-2099-1001", nvd: opensshCve, osv: [] }]);
    expect(m.match.product).toBe("OpenSSH (port 22)");
  });

  it("confirms on the strongest of several matching services in a recheck", () => {
    const ranges = [{ source: "nvd" as const, endExcluding: "9.8" }];
    expect(recheckVerdict(results([service({ port: 2222, version: null }), service()]), "svc:a:openbsd:openssh", ranges)).toMatchObject({ status: "confirmed", tier: "affected" });
    expect(recheckVerdict(results([service(), service({ port: 2222, version: null })]), "svc:a:openbsd:openssh", ranges)).toMatchObject({ status: "confirmed", tier: "affected" });
  });
});
