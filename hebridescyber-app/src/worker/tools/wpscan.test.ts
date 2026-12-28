import { describe, it, expect, vi, beforeEach } from "vitest";

const { execFileMock } = vi.hoisted(() => ({
  execFileMock: vi.fn(),
}));

vi.mock("node:child_process", () => ({
  execFile: (...args: unknown[]) => execFileMock(...args),
  default: { execFile: (...args: unknown[]) => execFileMock(...args) },
}));
vi.mock("node:util", () => ({
  promisify: () => execFileMock,
  default: { promisify: () => execFileMock },
}));

import { runWpScanCli } from "./wpscan";

// A finished wpscan 4.x run always carries the "finished" section's stop_time.
const finished = (body: Record<string, unknown>) => JSON.stringify({ ...body, stop_time: 1766040000, elapsed: 42 });

/** What node's execFile rejects with when the process exits non-zero. */
function exitError(code: number, stdout: string) {
  const err = new Error(`Command failed: wpscan --url https://example.com --api-token SECRET-TOKEN`) as Error & { code: number; stdout: string };
  err.code = code;
  err.stdout = stdout;
  return err;
}

beforeEach(() => {
  execFileMock.mockReset();
});

describe("runWpScanCli", () => {
  it("returns not_configured when binary is absent", async () => {
    const err = new Error("spawn wpscan ENOENT") as NodeJS.ErrnoException;
    err.code = "ENOENT";
    execFileMock.mockRejectedValueOnce(err);
    const result = await runWpScanCli("https://example.com");
    expect(result).toEqual({ status: "not_configured", findings: [] });
  });

  it("passes an explicit --enumerate (4.x enumerates nothing by default) and JSON output", async () => {
    execFileMock.mockResolvedValueOnce({ stdout: finished({}) });
    await runWpScanCli("https://example.com");
    const args = execFileMock.mock.calls[0][1] as string[];
    expect(args.slice(args.indexOf("--enumerate"), args.indexOf("--enumerate") + 2)).toEqual(["--enumerate", "vt,cb,dbe,tt"]);
    expect(args.slice(args.indexOf("--format"), args.indexOf("--format") + 2)).toEqual(["--format", "json"]);
  });

  it("parses config backups from JSON output", async () => {
    execFileMock.mockResolvedValueOnce({
      stdout: finished({ config_backups: { "https://example.com/wp-config.php.bak": {} } }),
    });
    const result = await runWpScanCli("https://example.com");
    expect(result.status).toBe("completed");
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].title).toContain("config backup");
    expect(result.findings[0].severity).toBe("high");
  });

  it("parses database exports", async () => {
    execFileMock.mockResolvedValueOnce({
      stdout: finished({ db_exports: { "https://example.com/dump.sql": {} } }),
    });
    const result = await runWpScanCli("https://example.com");
    expect(result.status).toBe("completed");
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].severity).toBe("critical");
  });

  it("parses theme vulnerabilities with CVEs, ignoring 4.x's added uuid/poc fields", async () => {
    execFileMock.mockResolvedValueOnce({
      stdout: finished({
        main_theme: {
          slug: "twentytwentyone",
          version: { number: "1.0" },
          vulnerabilities: [
            {
              title: "XSS in theme",
              uuid: "0f3c1a52-5c1f-4b7e-9d2a-1c2e3f4a5b6c",
              fixed_in: "1.1",
              poc: "GET /?s=<script>",
              references: { cve: ["2021-12345"] },
            },
          ],
        },
      }),
    });
    const result = await runWpScanCli("https://example.com");
    expect(result.status).toBe("completed");
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0].cveIds).toEqual(["CVE-2021-12345"]);
    expect(result.findings[0].fixedIn).toBe("1.1");
  });

  it("treats exit code 5 (vulnerabilities found) with finished JSON as completed", async () => {
    execFileMock.mockRejectedValueOnce(exitError(5, finished({ config_backups: { "https://example.com/wp-config.php~": {} } })));
    const result = await runWpScanCli("https://example.com");
    expect(result.status).toBe("completed");
    expect(result.findings).toHaveLength(1);
  });

  it("returns empty findings for a clean site that finished", async () => {
    execFileMock.mockResolvedValueOnce({ stdout: finished({}) });
    const result = await runWpScanCli("https://example.com");
    expect(result).toEqual({ status: "completed", findings: [] });
  });

  it.each([
    ["no token", { error: "No WPScan API Token given" }],
    ["no answer", { http_error: "HTTP Error: 500" }],
    ["an answer it can't read", { parse_error: "WPScan DB API returned an invalid response." }],
    ["the day's lookups used up", { plan: "free", requests_done_during_scan: 3, requests_remaining: 0 }],
  ])("says the theme check is unsettled when the vulnerability lookup failed: %s", async (_why, vuln_api) => {
    execFileMock.mockResolvedValueOnce({ stdout: finished({ vuln_api }) });
    const result = await runWpScanCli("https://example.com");
    expect(result).toEqual({ status: "completed", findings: [], incompleteChecks: ["wpscan.theme-vulnerability"] });
  });

  it("settles the theme check when the lookup worked", async () => {
    execFileMock.mockResolvedValueOnce({ stdout: finished({ vuln_api: { plan: "enterprise", requests_done_during_scan: 3, requests_remaining: "Unlimited" } }) });
    expect(await runWpScanCli("https://example.com")).toEqual({ status: "completed", findings: [] });
  });

  describe("never reports an unfinished scan as a clean one (rule 7)", () => {
    it("errors on a scan_aborted reason (exit 4), quoting it", async () => {
      execFileMock.mockRejectedValueOnce(
        exitError(4, JSON.stringify({ scan_aborted: "The remote website is up, but does not seem to be running WordPress.", target_url: "https://example.com/" })),
      );
      const result = await runWpScanCli("https://example.com");
      expect(result).toEqual({
        status: "error",
        findings: [],
        note: "wpscan scan aborted: The remote website is up, but does not seem to be running WordPress.",
      });
    });

    it("errors on a scan_aborted reason even with exit code 0", async () => {
      execFileMock.mockResolvedValueOnce({ stdout: JSON.stringify({ scan_aborted: "invalid option: --nope" }) });
      expect((await runWpScanCli("https://example.com")).status).toBe("error");
    });

    it("errors on output that isn't JSON, even with exit code 0", async () => {
      execFileMock.mockResolvedValueOnce({ stdout: "Scan Aborted: something" });
      const result = await runWpScanCli("https://example.com");
      expect(result).toEqual({ status: "error", findings: [], note: "wpscan output was not JSON (exit code 0)" });
    });

    it("errors on JSON that isn't an object", async () => {
      execFileMock.mockResolvedValueOnce({ stdout: "[]" });
      expect((await runWpScanCli("https://example.com")).status).toBe("error");
    });

    it("errors on JSON without stop_time (the scan did not finish)", async () => {
      execFileMock.mockResolvedValueOnce({ stdout: JSON.stringify({ config_backups: {} }) });
      const result = await runWpScanCli("https://example.com");
      expect(result.status).toBe("error");
      expect(result.status === "error" && result.note).toMatch(/stop_time/);
    });

    it("errors on any exit code other than 0 or 5, even with finished JSON", async () => {
      execFileMock.mockRejectedValueOnce(exitError(3, finished({})));
      const result = await runWpScanCli("https://example.com");
      expect(result).toEqual({ status: "error", findings: [], note: "wpscan exited with code 3" });
    });

    it("errors on a non-zero exit with no output", async () => {
      execFileMock.mockRejectedValueOnce(exitError(1, ""));
      expect((await runWpScanCli("https://example.com")).status).toBe("error");
    });

    it("errors on a timeout", async () => {
      const err = Object.assign(new Error("Command failed"), { killed: true, signal: "SIGTERM", code: null, stdout: "" });
      execFileMock.mockRejectedValueOnce(err);
      const result = await runWpScanCli("https://example.com");
      expect(result).toEqual({ status: "error", findings: [], note: "wpscan timed out after 180s" });
    });
  });

  it("never puts the API token (part of the failed command line) in the note", async () => {
    const before = process.env.WPSCAN_API_TOKEN;
    process.env.WPSCAN_API_TOKEN = "SECRET-TOKEN";
    try {
      for (const err of [exitError(3, ""), exitError(1, "not json"), Object.assign(exitError(0, ""), { code: "EPIPE" })]) {
        execFileMock.mockRejectedValueOnce(err);
        const result = await runWpScanCli("https://example.com");
        expect(result.status).toBe("error");
        expect(JSON.stringify(result)).not.toContain("SECRET-TOKEN");
      }
    } finally {
      if (before === undefined) delete process.env.WPSCAN_API_TOKEN;
      else process.env.WPSCAN_API_TOKEN = before;
    }
  });
});
