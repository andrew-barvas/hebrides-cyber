import { describe, it, expect, vi, beforeEach } from "vitest";

// networkExposure.ts shells out via execTool (promisified execFile with stdin
// closed), so mock the same two modules every other tool wrapper's test mocks.
// execFileMock routes by command: naabu and nmap answer from toolMock's queue,
// the exposureHelpers tools (cdncheck, dnsx, ssh-audit, tlsx) from helperMock,
// which defaults to "installed, found nothing".
const { execFileMock, toolMock, helperMock } = vi.hoisted(() => {
  const toolMock = vi.fn();
  const helperMock = vi.fn();
  const execFileMock = vi.fn((...args: unknown[]) => {
    const [cmd, ...rest] = args as [string, ...unknown[]];
    return ["cdncheck", "dnsx", "ssh-audit", "tlsx"].includes(cmd) ? helperMock(cmd, ...rest) : toolMock(cmd, ...rest);
  });
  return { execFileMock, toolMock, helperMock };
});
vi.mock("node:child_process", () => ({
  execFile: (...args: unknown[]) => execFileMock(...args),
  default: { execFile: (...args: unknown[]) => execFileMock(...args) },
}));
vi.mock("node:util", () => ({
  promisify: () => execFileMock,
  default: { promisify: () => execFileMock },
}));

import { parseNaabuJson, classifyPort, runNetworkExposure } from "./networkExposure";
import { SSH_ALGORITHM_CHECK, SSH_CVE_CHECK, TLS_CERT_CHECK, ZONE_TRANSFER_CHECK } from "./exposureHelpers";
import { createCveIndex, memoryCveIndexStore } from "../../lib/cveIndex";

// Real naabu `-json` output: one object per line, plus a progress line on
// stderr that never reaches stdout. Port 3306 (MySQL) and 6379 (Redis) are
// risky; 443 is expected/info. A duplicate 3306 must collapse.
const NAABU_JSON = [
  '{"ip":"93.184.216.34","port":443,"host":"example.com"}',
  '{"ip":"93.184.216.34","port":3306,"host":"example.com"}',
  '{"ip":"93.184.216.34","port":6379,"host":"example.com"}',
  '{"ip":"93.184.216.34","port":3306,"host":"example.com"}',
  "",
].join("\n");

// nmap -sV -oX - over the discovered ports.
const NMAP_XML = `<?xml version="1.0"?>
<nmaprun><host><ports>
<port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24.0"/></port>
<port protocol="tcp" portid="3306"><state state="open"/><service name="mysql" product="MySQL" version="8.0.35"><cpe>cpe:/a:mysql:mysql:8.0.35</cpe></service></port>
<port protocol="tcp" portid="6379"><state state="open"/><service name="redis"/></port>
</ports></host></nmaprun>`;

beforeEach(() => {
  toolMock.mockReset();
  helperMock.mockReset();
  // Installed, and found nothing (no CDN, no zone transfer, no SSH or TLS problem).
  helperMock.mockResolvedValue({ stdout: "", stderr: "" });
});

describe("parseNaabuJson", () => {
  it("extracts unique, sorted ports from the JSON lines", () => {
    expect(parseNaabuJson(NAABU_JSON)).toEqual([443, 3306, 6379]);
  });

  it("ignores non-JSON lines, banners and out-of-range ports", () => {
    const raw = ['[INF] Running SYN scan', '{"port":22}', '{"port":99999}', '{"port":0}', "not json"].join("\n");
    expect(parseNaabuJson(raw)).toEqual([22]);
  });

  it("returns an empty list for empty output", () => {
    expect(parseNaabuJson("")).toEqual([]);
  });
});

describe("classifyPort", () => {
  it("reuses ports.ts's risk/reason for a known dangerous port", () => {
    const c = classifyPort({ port: 6379, protocol: "tcp", state: "open", service: "redis", version: null });
    expect(c.risk).toBe("critical");
    expect(c.reason).toContain("Redis");
  });

  it("falls back to info with a generic reason for an unknown port", () => {
    const c = classifyPort({ port: 5000, protocol: "tcp", state: "open", service: "upnp", version: "1.0" });
    expect(c.risk).toBe("info");
    expect(c.reason).toContain("5000");
  });

  it("prefers nmap's detected service over the table's label", () => {
    const c = classifyPort({ port: 3306, protocol: "tcp", state: "open", service: "mysql", version: "8.0.35" });
    expect(c.service).toBe("mysql");
    expect(c.version).toBe("8.0.35");
  });
});

describe("runNetworkExposure", () => {
  it("runs naabu then nmap and classifies every discovered port", async () => {
    toolMock
      .mockResolvedValueOnce({ stdout: NAABU_JSON, stderr: "" }) // naabu
      .mockResolvedValueOnce({ stdout: NMAP_XML, stderr: "" }); // nmap
    const result = await runNetworkExposure("https://example.com");
    expect(result.status).toBe("completed");
    if (result.status !== "completed") return;
    expect(result.ports.map((p) => p.port)).toEqual([443, 3306, 6379]);
    expect(result.ports.find((p) => p.port === 6379)?.risk).toBe("critical");
    // parseNmapXml joins product + version ("MySQL" + "8.0.35").
    expect(result.ports.find((p) => p.port === 3306)?.version).toBe("MySQL 8.0.35");
    // First invocation is naabu with the host and top-ports.
    expect(toolMock.mock.calls[0][0]).toBe("naabu");
    expect(toolMock.mock.calls[1][0]).toBe("nmap");
  });

  it("matches identified services against the CVE index, reaching NVD's current vendor name", async () => {
    toolMock
      .mockResolvedValueOnce({ stdout: NAABU_JSON, stderr: "" })
      .mockResolvedValueOnce({ stdout: NMAP_XML, stderr: "" });
    const cveIndex = createCveIndex(
      memoryCveIndexStore({
        state: { backfill_completed_at: "2026-10-01T00:00:00Z", last_success_at: "2026-11-01T00:00:00Z", last_modified_through: "2026-11-01T00:00:00Z", cve_count: 1 },
        matches: [
          {
            cve_id: "CVE-2024-20963",
            part: "a",
            vendor: "oracle",
            product: "mysql",
            exact_version: null,
            any_update: false,
            start_including: "8.0.0",
            start_excluding: null,
            end_including: "8.0.35",
            end_excluding: null,
            conditional: false,
            criteria: "cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*",
          },
        ],
        records: [],
      }),
      { now: new Date("2026-11-01T12:00:00Z") }
    );
    const result = await runNetworkExposure("https://example.com", { cveIndex, fetchEol: async () => [{ cycle: "8.0", eol: "2026-04-30" }] });
    if (result.status !== "completed") throw new Error(result.status);
    expect(result.serviceCves.status).toBe("checked");
    const mysql = result.serviceCves.services.find((s) => s.port === 3306);
    expect(mysql?.matches.map((m) => m.cveId)).toEqual(["CVE-2024-20963"]);
    expect(result.ports.find((p) => p.port === 3306)?.cpes).toEqual(["cpe:/a:mysql:mysql:8.0.35"]);
    // nginx 1.24.0 and redis had no CPE: not looked up, so not resolvable this scan.
    expect(result.incompleteChecks).toEqual(["network-exposure.service-cve:443", "network-exposure.service-cve:6379"]);
  });

  it("leaves every service check unevaluated when no CVE index is given", async () => {
    toolMock
      .mockResolvedValueOnce({ stdout: NAABU_JSON, stderr: "" })
      .mockResolvedValueOnce({ stdout: NMAP_XML, stderr: "" });
    const result = await runNetworkExposure("https://example.com", { fetchEol: async () => null });
    if (result.status !== "completed") throw new Error(result.status);
    expect(result.serviceCves.status).toBe("not_configured");
    expect(result.incompleteChecks).toContain("network-exposure.service-cve");
  });

  it("reports not_configured when naabu is missing (ENOENT), never a clean result", async () => {
    const enoent = Object.assign(new Error("not found"), { code: "ENOENT" });
    toolMock.mockRejectedValueOnce(enoent);
    const result = await runNetworkExposure("https://example.com");
    expect(result.status).toBe("not_configured");
    expect(result.ports).toEqual([]);
  });

  it("reports an error (not clean) when naabu fails for another reason", async () => {
    toolMock.mockRejectedValueOnce(new Error("boom"));
    const result = await runNetworkExposure("https://example.com");
    expect(result.status).toBe("error");
  });

  it("treats no open ports as a genuine completed result", async () => {
    toolMock.mockResolvedValueOnce({ stdout: "", stderr: "" });
    const result = await runNetworkExposure("https://example.com");
    expect(result.status).toBe("completed");
    if (result.status !== "completed") return;
    expect(result.ports).toEqual([]);
    expect(result.incompleteChecks).toEqual([]);
  });

  it("falls back to the discovered ports with no service when nmap fails", async () => {
    toolMock
      .mockResolvedValueOnce({ stdout: '{"port":6379}', stderr: "" }) // naabu
      .mockRejectedValueOnce(Object.assign(new Error("nmap gone"), { code: "ENOENT" })); // nmap
    const result = await runNetworkExposure("https://example.com");
    expect(result.status).toBe("completed");
    if (result.status !== "completed") return;
    expect(result.ports).toHaveLength(1);
    expect(result.ports[0]).toMatchObject({ port: 6379, risk: "critical", version: null });
    // No banners at all: nothing was matched, and nothing may be resolved.
    expect(result.serviceCves.status).toBe("error");
    expect(result.incompleteChecks).toEqual([
      "network-exposure.service-cve",
      "network-exposure.service-eol",
      "network-exposure.service-version-unknown",
      // Without nmap nothing says which ports speak SSH or TLS.
      "network-exposure.ssh-weak-algorithm",
      "network-exposure.ssh-cve",
      "network-exposure.tls-cert",
    ]);
  });

  it("carries through a naabu port nmap reports closed on its own connect", async () => {
    toolMock
      .mockResolvedValueOnce({ stdout: '{"port":3306}\n{"port":6379}', stderr: "" }) // naabu found two
      .mockResolvedValueOnce({ stdout: `<?xml version="1.0"?><nmaprun><host><ports><port protocol="tcp" portid="3306"><state state="open"/><service name="mysql"/></port></ports></host></nmaprun>`, stderr: "" });
    const result = await runNetworkExposure("https://example.com");
    expect(result.status).toBe("completed");
    if (result.status !== "completed") return;
    expect(result.ports.map((p) => p.port)).toEqual([3306, 6379]);
  });

  it("rejects an invalid URL", async () => {
    const result = await runNetworkExposure("not a url");
    expect(result.status).toBe("error");
  });
});

describe("runNetworkExposure reading versions only (a recheck)", () => {
  const SSH_AND_TLS = `<nmaprun><host><ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1"/></port>
<port protocol="tcp" portid="8443"><state state="open"/><service name="https" product="nginx" version="1.24.0"/></port>
</ports></host></nmaprun>`;
  const commands = () => execFileMock.mock.calls.map(([cmd]) => cmd);
  beforeEach(() => {
    execFileMock.mockClear();
  });

  it("finds the open ports and reads each service's version, and runs nothing else", async () => {
    toolMock.mockResolvedValueOnce({ stdout: '{"port":22}\n{"port":8443}', stderr: "" }).mockResolvedValueOnce({ stdout: SSH_AND_TLS, stderr: "" });
    const result = await runNetworkExposure("https://example.com", { versionsOnly: true, fetchEol: async () => null });
    expect(commands()).toEqual(["cdncheck", "naabu", "nmap"]);
    expect(result).toMatchObject({ status: "completed", ports: [{ port: 22, version: expect.stringContaining("8.9p1") }, { port: 8443 }], findings: [] });
    // What was skipped is unevaluated, never clean.
    expect((result as { incompleteChecks: string[] }).incompleteChecks).toEqual(
      expect.arrayContaining([ZONE_TRANSFER_CHECK, SSH_ALGORITHM_CHECK, SSH_CVE_CHECK, TLS_CERT_CHECK])
    );
  });

  it("asks for no zone transfer when nothing is open or the host is behind a CDN", async () => {
    toolMock.mockResolvedValueOnce({ stdout: "", stderr: "" });
    expect(await runNetworkExposure("https://example.com", { versionsOnly: true })).toMatchObject({ status: "completed", ports: [] });
    helperMock.mockResolvedValue({ stdout: '{"input":"example.com","cdn":true,"cdn_name":"cloudflare"}', stderr: "" });
    expect(await runNetworkExposure("https://example.com", { versionsOnly: true })).toMatchObject({ status: "not_applicable" });
    expect(commands()).toEqual(["cdncheck", "naabu", "cdncheck"]);
  });
});

describe("runNetworkExposure with the exposure helpers", () => {
  it("doesn't port-scan a CDN or WAF edge, and says so instead of reporting it clean", async () => {
    helperMock.mockImplementation(async (cmd: string) =>
      cmd === "cdncheck" ? { stdout: '{"input":"example.com","ip":"104.16.1.1","cdn":true,"cdn_name":"cloudflare"}\n', stderr: "" } : { stdout: "", stderr: "" }
    );
    const result = await runNetworkExposure("https://example.com");
    expect(result.status).toBe("not_applicable");
    if (result.status !== "not_applicable") return;
    expect(result.note).toContain("cloudflare");
    expect(toolMock).not.toHaveBeenCalled();
  });

  it("audits SSH ports, checks non-443 TLS certificates and reports an open zone transfer", async () => {
    helperMock.mockImplementation(async (cmd: string, args: string[]) => {
      if (cmd === "dnsx") return { stdout: '{"host":"example.com","axfr":{"host":"example.com","chain":[{"resolver":["ns1.example.com:53"],"all":["a","b","c"]}]}}\n', stderr: "" };
      if (cmd === "tlsx") return { stdout: `{"host":"example.com","port":"8443","probe_status":true,"self_signed":true,"subject_cn":"localhost"}\n`, stderr: "" };
      if (cmd === "ssh-audit") {
        expect(args).toContain("22");
        const report = { banner: { software: "OpenSSH_7.4" }, kex: [{ algorithm: "diffie-hellman-group1-sha1", notes: { fail: ["using small 1024-bit modulus"] } }], cves: [{ name: "CVE-2018-15473", cvssv2: 5.3, description: "enumerate usernames" }] };
        throw Object.assign(new Error("exit 2"), { code: 2, stdout: JSON.stringify(report) });
      }
      return { stdout: "", stderr: "" };
    });
    toolMock
      .mockResolvedValueOnce({ stdout: '{"port":22}\n{"port":8443}', stderr: "" })
      .mockResolvedValueOnce({
        stdout: `<?xml version="1.0"?><nmaprun><host><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="7.4"/></port><port protocol="tcp" portid="8443"><state state="open"/><service name="https-alt" tunnel="ssl"/></port></ports></host></nmaprun>`,
        stderr: "",
      });
    const result = await runNetworkExposure("https://example.com");
    expect(result.status).toBe("completed");
    if (result.status !== "completed") return;
    expect(result.findings.map((f) => f.checkId).sort()).toEqual(
      ["network-exposure.ssh-cve:22:CVE-2018-15473", "network-exposure.ssh-weak-algorithm:22", "network-exposure.tls-cert:8443", "network-exposure.zone-transfer:example.com"].sort()
    );
    expect(result.incompleteChecks.some((c) => c.startsWith("network-exposure.ssh") || c.startsWith("network-exposure.tls") || c.includes("zone"))).toBe(false);
  });

  it("marks a helper's checks unevaluated when it isn't installed or fails", async () => {
    helperMock.mockImplementation(async (cmd: string) => {
      if (cmd === "ssh-audit") throw Object.assign(new Error("not installed"), { code: "ENOENT" });
      if (cmd === "dnsx") throw new Error("boom");
      return { stdout: "", stderr: "" };
    });
    toolMock
      .mockResolvedValueOnce({ stdout: '{"port":22}', stderr: "" })
      .mockResolvedValueOnce({ stdout: `<?xml version="1.0"?><nmaprun><host><ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port></ports></host></nmaprun>`, stderr: "" });
    const result = await runNetworkExposure("https://example.com");
    if (result.status !== "completed") throw new Error(result.status);
    expect(result.incompleteChecks).toEqual(expect.arrayContaining(["network-exposure.ssh-weak-algorithm", "network-exposure.ssh-cve", "network-exposure.zone-transfer"]));
  });
});
