// Runs the real nuclei against the local test app (tests/fixtures/test-app)
// through runNuclei, as a scheduled scan does. Skipped unless
// RUN_TOOL_INTEGRATION=1: it needs nuclei installed (it fetches its templates
// on first run) and the app running, as the tool-integration CI job arranges.
//
// Regression: nuclei reads targets from a piped stdin, and execFile left
// stdin open, so nuclei waited for input until it was killed at the timeout,
// on every scan, with no results (see src/lib/execTool.ts).
import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { EQUIVALENCES, NUCLEI_PATH_TEMPLATES } from "../../lib/findingConsolidation";
import { NUCLEI_TIMEOUT_MS, runNuclei } from "./nuclei";

const PINNED_TEMPLATES = /^NUCLEI_TEMPLATES_VERSION=(\S+)/m.exec(readFileSync(resolve(__dirname, "../../../docker/scan-tools.sh"), "utf8"))?.[1];
const templatesConfig = (): Record<string, string> => JSON.parse(readFileSync(join(homedir(), ".config/nuclei/.templates-config.json"), "utf8"));

const base = process.env.TEST_APP_URL ?? "http://127.0.0.1:8099";

describe.skipIf(process.env.RUN_TOOL_INTEGRATION !== "1")("nuclei against the local test app", () => {
  it("finishes the scan instead of being killed at the timeout", async () => {
    const result = await runNuclei(`${base}/`, []);
    // `status: "completed"` IS the regression signal: a stdin-hung nuclei is
    // SIGTERM'd at NUCLEI_TIMEOUT_MS and returns an error, never
    // "completed". A tight wall-clock bound on top of this only adds CI flake
    // (a legitimately slow-but-finished run once clocked 110.06s), so it's gone.
    expect(result).toMatchObject({ status: "completed" });
    if (result.status !== "completed") return;

    // The address ends in "/", as many saved ones do: that used to turn these
    // templates' requests into "//.env" and miss the file.
    const env = result.findings.find((f) => f.templateId === "generic-env");
    expect(env?.matchedAt).toEqual([`${base}/.env`]);
    // One finding per template, however many matchers fired.
    const ids = result.findings.map((f) => f.templateId);
    expect(ids).toEqual([...new Set(ids)]);
    expect(result.findings.find((f) => f.templateId === "http-missing-security-headers")?.matchers?.length).toBeGreaterThan(1);
  }, NUCLEI_TIMEOUT_MS + 30_000);

  it("ran with the pinned templates and left them in place", () => {
    expect(templatesConfig()["nuclei-templates-version"]).toBe(PINNED_TEMPLATES);
  });

  // A renamed or removed template would stop merging without anyone noticing.
  it("has every template that findingConsolidation.ts merges by id", () => {
    const wanted = new Set([...EQUIVALENCES.flatMap((e) => e.nuclei ?? []), ...NUCLEI_PATH_TEMPLATES]);
    const dir = templatesConfig()["nuclei-templates-directory"];
    for (const file of readdirSync(dir, { recursive: true, encoding: "utf8" })) {
      if (!file.endsWith(".yaml") || wanted.size === 0) continue;
      const id = /^id:\s*(\S+)/m.exec(readFileSync(join(dir, file), "utf8"))?.[1];
      if (id) wanted.delete(id);
    }
    expect([...wanted]).toEqual([]);
  }, 60_000);
});
