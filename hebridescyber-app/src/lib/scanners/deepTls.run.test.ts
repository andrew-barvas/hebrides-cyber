// runDeepTls() with testssl.sh and the handshakes mocked: which runs ask for
// plain handshakes, and that what they saw reaches the findings.
import { beforeEach, describe, expect, it, vi } from "vitest";

const { execToolMock, readTlsServingMock } = vi.hoisted(() => ({ execToolMock: vi.fn(), readTlsServingMock: vi.fn() }));
vi.mock("../execTool", () => ({ execTool: (...args: unknown[]) => execToolMock(...args) }));
vi.mock("./tlsServing", () => ({ readTlsServing: readTlsServingMock }));

import { writeFile } from "node:fs/promises";
import { runDeepTls } from "./deepTls";

const low = (id: string) => ({ id, severity: "LOW", finding: "x" });

/** testssl.sh writes these entries to its --jsonfile, then exits (or fails). */
function testsslWrites(entries: unknown[], error?: Error) {
  execToolMock.mockImplementation(async (_bin: string, args: string[]) => {
    await writeFile(args[args.indexOf("--jsonfile") + 1], JSON.stringify(entries));
    if (error) throw error;
    return { stdout: "", stderr: "" };
  });
}

beforeEach(() => {
  execToolMock.mockReset();
  readTlsServingMock.mockReset();
  readTlsServingMock.mockResolvedValue({ azurePlatform: "*.p.azurewebsites.net", servesWildcard: false, ocspStapled: false });
});

describe("runDeepTls and plain handshakes", () => {
  it("uses them for the verdicts they can settle, on a clean and on a salvaged run", async () => {
    for (const error of [undefined, new Error("timed out")]) {
      testsslWrites([low("cert_trust_wildcard"), low("OCSP_stapling"), low("cipherlist_OBSOLETED")], error);
      const result = await runDeepTls("https://www.example.com:8443/");
      expect(readTlsServingMock).toHaveBeenLastCalledWith("www.example.com", 8443, { checkStapling: true });
      expect(result.findings.map((f) => [f.checkId, f.severity])).toEqual([
        ["deep-tls.finding:OCSP_stapling", "info"],
        ["deep-tls.weak-cipher-suites", "info"],
      ]);
    }
  });

  it("checks stapling only when testssl reported it missing", async () => {
    testsslWrites([low("cert_trust_wildcard")]);
    await runDeepTls("https://www.example.com/");
    expect(readTlsServingMock).toHaveBeenCalledWith("www.example.com", 443, { checkStapling: false });
  });

  it("makes none when they couldn't change anything", async () => {
    testsslWrites([low("TLS1"), { id: "OCSP_stapling", severity: "OK", finding: "offered" }]);
    const result = await runDeepTls("https://www.example.com/");
    expect(readTlsServingMock).not.toHaveBeenCalled();
    expect(result.findings.map((f) => f.checkId)).toEqual(["deep-tls.finding:TLS1"]);
  });
});
