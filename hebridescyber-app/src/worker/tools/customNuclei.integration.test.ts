// Runs the real nuclei on customer templates against the local test app, for what
// the mocked tests can only assume: that its request log names each template, and
// leaves out one it refuses to load. Skipped unless RUN_TOOL_INTEGRATION=1.
import { describe, it, expect } from "vitest";
import { runCustomNuclei } from "./customNuclei";

const base = process.env.TEST_APP_URL ?? "http://127.0.0.1:8099";
const template = (id: string, matcher: string) => ({
  template_id: id,
  yaml: `id: ${id}
info:
  name: ${id}
  severity: low
http:
  - method: GET
    path: ["{{BaseURL}}/api/health"]
    matchers:
      - ${matcher}
`,
});
const matches = template("answers-ok", "{ type: status, status: [200] }");
const silent = template("finds-nothing", "{ type: status, status: [418] }");
// Go's regular expressions have no lookahead, so nuclei won't load this one.
const refused = template("bad-regex", '{ type: regex, regex: ["(?=x)y"] }');

describe.skipIf(process.env.RUN_TOOL_INTEGRATION !== "1")("custom nuclei checks against the local test app", () => {
  it("vouches for each template that ran, even two sending the same request, and not for one nuclei refuses", async () => {
    const result = await runCustomNuclei(base, [matches, silent, refused]);
    expect(result).toMatchObject({ status: "completed", findings: [{ templateId: "answers-ok" }], skipped: ["bad-regex"] });
    expect(result.status === "completed" && [...result.ran].sort()).toEqual(["answers-ok", "finds-nothing"]);
  }, 120_000);

  it("is an error when nothing answers", async () => {
    expect((await runCustomNuclei("http://127.0.0.1:9", [silent])).status).toBe("error");
  }, 120_000);
});
