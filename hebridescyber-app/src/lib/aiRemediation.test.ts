import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { generateAiRemediation } from "./aiRemediation";

const finding = { checkId: "headers.csp", severity: "medium" as const, title: "No CSP", detail: "d" };

describe("generateAiRemediation", () => {
  const answer = (finish_reason: string) => vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, json: async () => ({ choices: [{ finish_reason, message: { content: "Add this:\n```\nadd_header Content-Sec" } }] }) }));
  beforeEach(() => {
    for (const name of ["AZURE_OPENAI_ENDPOINT", "AZURE_OPENAI_KEY", "AZURE_OPENAI_DEPLOYMENT"]) vi.stubEnv(name, "https://ai.example.test");
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it("refuses an answer that was cut off: half a command is worse than none", async () => {
    answer("length");
    expect(await generateAiRemediation(finding, [])).toMatchObject({ status: "error", message: expect.stringContaining("cut off") });
    answer("stop");
    expect(await generateAiRemediation(finding, [])).toMatchObject({ status: "ok" });
  });
});
