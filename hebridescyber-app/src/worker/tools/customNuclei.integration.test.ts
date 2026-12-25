// Runs the real nuclei on customer templates against the local test app, for what
// the mocked tests can only assume: that its request log names each template, and
// leaves out one it refuses to load. Skipped unless RUN_TOOL_INTEGRATION=1.
import { describe, it, expect } from "vitest";
import { runCustomNuclei } from "./customNuclei";

const base = process.env.TEST_APP_URL ?? "http://127.0.0.1:8099";
// `author` is a whole line, or nothing for a template saved without one.
const template = (id: string, matcher: string, author = "  author: test\n") => ({
  template_id: id,
  yaml: `id: ${id}
info:
  name: ${id}
${author}  severity: low
http:
  - method: GET
    path: ["{{BaseURL}}/api/health"]
    matchers:
      - ${matcher}
`,
});
const matches = template("answers-ok", "{ type: status, status: [200] }");
const silent = template("finds-nothing", "{ type: status, status: [418] }");
// Not a jq expression. Our validator can't tell, so only nuclei refuses this one.
const refused = template("bad-jq", '{ type: status, status: [200] }\n    extractors: [{ type: json, json: ["(("] }]');

describe.skipIf(process.env.RUN_TOOL_INTEGRATION !== "1")("custom nuclei checks against the local test app", () => {
  it("vouches for each template that ran, even two sending the same request, and not for one nuclei refuses", async () => {
    const result = await runCustomNuclei(base, [matches, silent, refused]);
    expect(result, JSON.stringify(result)).toMatchObject({ status: "completed", findings: [{ templateId: "answers-ok" }], skipped: ["bad-jq"] });
    expect(result.status === "completed" && [...result.ran].sort()).toEqual(["answers-ok", "finds-nothing"]);
  }, 120_000);

  it("runs a template saved with no author, or a blank one", async () => {
    const ok = "{ type: status, status: [200] }";
    const blanks = { absent: "", empty: "  author:\n", spaces: '  author: "  "\n', "empty-list": "  author: []\n", "null-list": "  author: [~]\n" };
    const result = await runCustomNuclei(base, Object.entries(blanks).map(([id, line]) => template(id, ok, line)));
    expect(result, JSON.stringify(result)).toMatchObject({ status: "completed", skipped: [] });
    expect(result.status === "completed" && [...result.ran].sort()).toEqual(Object.keys(blanks).sort());
  }, 120_000);

  it("is an error when nothing answers", async () => {
    // This note, not just any error: a nuclei that wouldn't start is an error too.
    expect(await runCustomNuclei("http://127.0.0.1:9", [silent])).toMatchObject({ status: "error", note: expect.stringContaining("ran no template to the end") });
  }, 120_000);
});
