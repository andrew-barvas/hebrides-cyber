import { describe, expect, it } from "vitest";
import { compactFacts, isOrderable, javaVersion, observeDevice, observeHost, observeKitItem, readDeviceFacts, stableJson, unobservedAsset, type HostScanRow } from "./assets";

const NOW = new Date("2026-12-14T12:00:00.000Z");
const fingerprint = (names: Array<[string, string | null]>) => ({
  status: "checked" as const,
  technologies: names.map(([name, version]) => ({ name, version, category: "web-server", confidence: "high" as const, source: "header" as const })),
  riskySoftware: [],
});

describe("observeHost", () => {
  it("makes a website asset and one service per open port", () => {
    const row: HostScanRow = {
      host: "www.example.test",
      scanId: "s1",
      scannedAt: "2026-12-13T00:00:00.000Z",
      results: {
        fingerprint: fingerprint([["IIS", "10.0"], ["ASP.NET", null]]),
        extended: {
          nmap: {
            status: "completed",
            ports: [
              { port: 443, protocol: "tcp", state: "open", service: "https", product: "Microsoft IIS httpd", productVersion: "10.0" },
              { port: 8080, protocol: "tcp", state: "closed", service: "http" },
              { port: 22, protocol: "", state: "open", service: "", product: undefined },
            ] as never,
          },
        },
      },
    };
    const { assets, serviceScanFailed } = observeHost(row);
    expect(serviceScanFailed).toEqual([]);
    expect(assets.map((a) => a.key)).toEqual(["www.example.test", "www.example.test:443/tcp", "www.example.test:22/tcp"]);
    expect(assets[0]).toMatchObject({ kind: "web_host", health: { state: "ok" }, facts: { web: [{ tech: "IIS", version: "10.0", packagedBy: null }, { tech: "ASP.NET", version: null, packagedBy: null }] } });
    expect(assets[1]).toMatchObject({ label: "www.example.test port 443 (https)", facts: { service: { port: 443, product: "Microsoft IIS httpd", version: "10.0" } } });
    expect(assets[2]).toMatchObject({ label: "www.example.test port 22", facts: { service: { product: null, version: null } } });
  });

  it("marks the website Couldn't check when fingerprinting failed, and reports a failed service scan", () => {
    const { assets, serviceScanFailed } = observeHost({
      host: "h",
      scanId: "s",
      scannedAt: "2026-12-13T00:00:00.000Z",
      results: { fingerprint: { status: "error", note: "timeout" }, extended: { nmap: { status: "error" } } },
    });
    expect(assets).toHaveLength(1);
    expect(assets[0].health).toEqual({ state: "error", note: "the last scan of h couldn't read what the site runs" });
    expect(serviceScanFailed).toEqual(["h"]);
    expect(observeHost({ host: "h", scanId: "s", scannedAt: "x", results: null }).assets[0].health.state).toBe("error");
  });
});

describe("observeHost: scripts it couldn't read", () => {
  const unread = (webapp: unknown) => observeHost({ host: "h", scanId: "s", scannedAt: "x", results: { fingerprint: fingerprint([["IIS", "10.0"]]), webapp: webapp as never } }).assets[0].unreadTech;
  const read = { status: "checked", jsLibraries: [], drupal: null, joomla: null };

  it("names the libraries a scan can't say are gone", () => {
    expect(unread(undefined)).toBeUndefined();
    expect(unread(read)).toBeUndefined();
    expect(unread({ ...read, incompleteChecks: ["webapp.wp-plugin-detected"] })).toBeUndefined();
    expect(unread({ ...read, incompleteChecks: ["webapp.vulnerable-js-lib:jQuery", "webapp.vulnerable-js-lib:DOMPurify"] })).toEqual(["jQuery", "DOMPurify"]);
    for (const failed of [{ ...read, incompleteChecks: ["webapp.vulnerable-js-lib"] }, { status: "error", note: "timed out" }]) expect(unread(failed)).toEqual(expect.arrayContaining(["jQuery", "Lodash", "Prototype.js"]));
  });
});

describe("observeKitItem", () => {
  it("uses the catalogue name and normalised version, or the customer's own name", () => {
    const listed = observeKitItem({ id: "k1", owner: "o", catalogue_id: "fortinet-fortigate", other_name: null, label: "Office firewall", model: null, version: " 7.2.5 ", updated_at: "2026-12-01T00:00:00.000Z" });
    expect(listed).toMatchObject({ kind: "kit_item", key: "kit:k1", label: "Office firewall", observedAt: "2026-12-01T00:00:00.000Z", facts: { kit: { catalogueId: "fortinet-fortigate" } } });
    expect(listed.facts.kit!.version).toBe("7.2.5");
    const other = observeKitItem({ id: "k2", owner: "o", catalogue_id: null, other_name: "Acme NAS", label: null, model: null, version: "" });
    expect(other).toMatchObject({ label: "Acme NAS", observedAt: null, facts: { kit: { catalogueId: null, product: "Acme NAS", version: null } } });
  });
});

describe("javaVersion", () => {
  it("pads a JDK version to four parts so a fix in 17.0.21.1 can be placed", () => {
    expect(javaVersion("17.0.21")).toBe("17.0.21.0");
    expect(javaVersion("21")).toBe("21.0.0.0");
    expect(javaVersion("17.0.21.1")).toBe("17.0.21.1");
    expect(javaVersion("27.0.1.1.4")).toBe("27.0.1.1.4");
  });

  it("reads Java 8's form and leaves anything else alone", () => {
    expect(javaVersion("1.8.0_392")).toBe("1.8.0.392");
    expect(javaVersion("1.8.0")).toBe("1.8.0");
    expect(javaVersion("17-ea")).toBe("17-ea");
  });
});

describe("readDeviceFacts", () => {
  it("reads the agent inventory and phase 4's optional facts", () => {
    const facts = readDeviceFacts({
      os: { family: "windows", name: "Windows 11", version: "10.0", build: "26100" },
      software_checked: true,
      software: [{ name: "7-Zip", version: "23.01" }, { name: "" }, "junk"],
      hotfixes: [{ id: "kb5000001" }, { id: "5000002" }, { id: "KB5000001" }, { id: "not a kb" }],
      facts: {
        dotnet: { checked: true, releases: ["4.8.1"], updates: ["KB5042222", "bad"] },
        java: { checked: true, runtimes: [{ version: "17.0.10", vendor: "Adoptium" }, { vendor: "no version" }] },
        http_sys: { checked: true, version: "10.0.26100.1" },
        iis: { checked: true, installed: true },
        cpu: { checked: true, features: ["AVX2", "avx512vbmi"] },
      },
    });
    expect(facts).toEqual({
      osFamily: "windows",
      osName: "Windows 11",
      osVersion: "10.0",
      osBuild: "26100",
      softwareChecked: true,
      software: [{ name: "7-Zip", version: "23.01" }],
      hotfixes: ["KB5000001", "KB5000002"],
      dotnet: { checked: true, releases: ["4.8.1"], updates: ["KB5042222"] },
      java: { checked: true, runtimes: [{ version: "17.0.10.0", vendor: "Adoptium" }] },
      httpSys: { checked: true, version: "10.0.26100.1" },
      iis: { checked: true, installed: true },
      cpu: { checked: true, features: ["avx2", "avx512vbmi"], virtualMachine: null },
    });
  });

  it("reads the VM flag the agent sends", () => {
    expect(readDeviceFacts({ os: { family: "linux" }, facts: { cpu: { checked: true, features: [], virtual_machine: true } } })!.cpu).toEqual({ checked: true, features: [], virtualMachine: true });
  });

  it("leaves phase 4 facts out until the agent sends them, and refuses an unreadable inventory", () => {
    const facts = readDeviceFacts({ os: { family: "plan9" }, facts: { http_sys: { checked: false, version: "" } } })!;
    expect(facts.osFamily).toBeNull();
    expect(facts.softwareChecked).toBe(false);
    expect(facts.dotnet).toBeUndefined();
    expect(facts.httpSys).toEqual({ checked: false, version: null });
    expect(readDeviceFacts(null)).toBeNull();
    expect(readDeviceFacts({ software: [] })).toBeNull();
    expect(readDeviceFacts([])).toBeNull();
  });
});

describe("observeDevice", () => {
  const device = { id: "d1", name: "FILESERVER", hostname: "fs01", last_seen_at: "2026-12-14T00:00:00.000Z", revoked_at: null };
  const inv = { inventory: { os: { family: "windows" }, software_checked: true, software: [], hotfixes: [] }, received_at: "2026-12-14T00:00:00.000Z" };

  it("is ok for a recent report, stale after 7 days, and an error when unreadable", () => {
    expect(observeDevice(device, inv, NOW)).toMatchObject({ kind: "device", key: "device:d1", label: "FILESERVER", health: { state: "ok" } });
    expect(observeDevice({ ...device, last_seen_at: "2026-12-01T00:00:00.000Z" }, inv, NOW)!.health).toEqual({ state: "stale", note: "the agent on FILESERVER hasn't reported since 2026-12-01" });
    expect(observeDevice(device, null, NOW)!.health).toEqual({ state: "error", note: "we couldn't read the last report from the agent on FILESERVER" });
    expect(observeDevice({ ...device, name: "" }, inv, NOW)!.label).toBe("fs01");
  });

  it("skips a revoked device and one that has never reported", () => {
    expect(observeDevice({ ...device, revoked_at: "2026-12-01T00:00:00.000Z" }, inv, NOW)).toBeNull();
    expect(observeDevice({ ...device, last_seen_at: null }, inv, NOW)).toBeNull();
  });
});

describe("stored facts", () => {
  it("compactFacts dedupes and cuts the software list to fit, and leaves other assets alone", () => {
    const web = { web: [{ tech: "IIS", version: null, packagedBy: null }] };
    expect(compactFacts(web)).toBe(web);
    const software = Array.from({ length: 3000 }, (_, i) => ({ name: `Program number ${i} with a long name`, version: "1.0.0" }));
    const device = { osFamily: "windows" as const, osName: "", osVersion: "", osBuild: "", softwareChecked: true, software: [software[0], software[0], ...software], hotfixes: [] };
    const out = compactFacts({ device });
    expect(out.device!.softwareTruncated).toBe(true);
    expect(out.device!.software.length).toBeLessThan(3000);
    expect(new Set(out.device!.software.map((s) => s.name)).size).toBe(out.device!.software.length);
    expect(compactFacts({ device: { ...device, software: software.slice(0, 3) } }).device!.softwareTruncated).toBeUndefined();
  });

  it("stableJson sorts keys and drops undefined", () => {
    expect(stableJson({ b: 1, a: [2, { d: undefined, c: null }] })).toBe('{"a":[2,{"c":null}],"b":1}');
    expect(stableJson(undefined)).toBe("null");
  });

  it("unobservedAsset keeps the stored facts with the new health", () => {
    expect(unobservedAsset({ kind: "web_host", asset_key: "h", label: "h", facts: { web: [] }, last_seen_at: null }, "old")).toEqual({
      kind: "web_host",
      key: "h",
      label: "h",
      health: { state: "stale", note: "old" },
      observedAt: null,
      facts: { web: [] },
    });
    expect(unobservedAsset({ kind: "device", asset_key: "d", label: "d", facts: "junk", last_seen_at: null }, "x", "error").facts).toEqual({});
  });

  it("isOrderable", () => {
    expect(isOrderable("10.0.1")).toBe(true);
    expect(isOrderable("")).toBe(false);
    expect(isOrderable(null)).toBe(false);
  });
});
