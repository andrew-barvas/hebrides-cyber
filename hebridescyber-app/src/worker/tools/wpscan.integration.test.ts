// Runs the real wpscan (4.x) with the wrapper's own arguments against the local
// test app (tests/fixtures/test-app), which is not WordPress. Skipped unless
// RUN_TOOL_INTEGRATION=1: it needs wpscan installed and the app running, as
// the tool-integration CI job arranges.
//
// What it proves: wpscan accepts every flag runWpScanCli passes (an unknown
// flag or --enumerate choice fails option parsing before any request, with a
// different message), and an aborted scan comes back as status "error" with
// wpscan's reason, never as a clean "completed" with no findings. Until
// 2026-12-18 the wrapper read an aborted run's JSON as a clean scan.
import { describe, it, expect } from "vitest";
import { runWpScanCli } from "./wpscan";

const base = process.env.TEST_APP_URL ?? "http://127.0.0.1:8099";

describe.skipIf(process.env.RUN_TOOL_INTEGRATION !== "1")("wpscan against the local (non-WordPress) test app", () => {
  it("reports the aborted scan as an error carrying wpscan's reason", async () => {
    const result = await runWpScanCli(`${base}/`);
    if (result.status !== "error") throw new Error(`expected error, got ${JSON.stringify(result)}`);
    expect(result.note).toMatch(/scan aborted/i);
    expect(result.note).toMatch(/WordPress/i);
  }, 300_000);
});
