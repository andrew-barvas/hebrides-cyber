import { describe, it, expect, vi, beforeEach } from "vitest";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import path from "node:path";

const { exec } = vi.hoisted(() => ({ exec: vi.fn() }));
vi.mock("../../lib/execTool", () => ({ execTool: exec }));

import { buildCustomNucleiArgs, runCustomNuclei } from "./customNuclei";

const yaml = (id: string, pathLine = '"{{BaseURL}}/x"') => `id: ${id}
info:
  name: ${id} name
  severity: medium
http:
  - method: GET
    path: [${pathLine}]
    matchers:
      - type: status
        status: [200]
`;

beforeEach(() => {
  exec.mockReset();
});

type Sent = { id: string; error?: string };
/** Stands in for nuclei: writes its request log, and its results when there are any. */
function nuclei(sent: Sent[], results?: unknown[] | string) {
  exec.mockImplementation(async (_bin: string, args: string[]) => {
    const dir = args[args.indexOf("-t") + 1];
    const lines = sent.map((s) => JSON.stringify({ template: path.join(dir, `${s.id}.yaml`), type: "http", input: "https://example.com/x", error: s.error ?? "none" }));
    writeFileSync(args[args.indexOf("-trace-log") + 1], lines.join("\n"));
    if (results !== undefined) writeFileSync(args[args.indexOf("-json-export") + 1], typeof results === "string" ? results : JSON.stringify(results));
    return { stdout: "", stderr: "" };
  });
}
const saved = (...ids: string[]) => ids.map((id) => ({ template_id: id, yaml: yaml(id) }));

describe("buildCustomNucleiArgs", () => {
  const args = buildCustomNucleiArgs("https://example.com", "/tmp/d", "/tmp/d/out.json", "/tmp/d/trace.log");
  const flags = args.filter((a) => a.startsWith("-"));

  it("targets one site, from one directory", () => {
    expect(args.slice(args.indexOf("-target"), args.indexOf("-target") + 2)).toEqual(["-target", "https://example.com"]);
    expect(args.filter((a) => a === "-target")).toHaveLength(1);
    expect(args[args.indexOf("-t") + 1]).toBe("/tmp/d");
  });

  it("turns off out-of-band callbacks and update checks, and never enables code, headless or local files", () => {
    expect(flags).toEqual(expect.arrayContaining(["-ni", "-duc"]));
    for (const banned of ["-code", "-headless", "-lfa", "-allow-local-file-access", "-dast", "-fuzz", "-iserver", "-l", "-list"]) expect(flags).not.toContain(banned);
  });

  it("logs each template's own requests, never one shared by several", () => {
    expect(args[args.indexOf("-trace-log") + 1]).toBe("/tmp/d/trace.log");
    expect(flags).toContain("-disable-clustering");
  });

  it("is rate limited", () => {
    expect(args[args.indexOf("-rl") + 1]).toBe("5");
    expect(args[args.indexOf("-c") + 1]).toBe("3");
  });
});

describe("runCustomNuclei", () => {
  it("re-validates every template and never hands an invalid one to nuclei", async () => {
    let seen: string[] = [];
    exec.mockImplementation(async (...a: unknown[]) => {
      const args = a[1] as string[];
      const dir = args[args.indexOf("-t") + 1];
      seen = readdirSync(dir).sort();
      // Nothing from the invalid templates was written for nuclei to read.
      writeFileSync(path.join(dir, "results.json"), "[]");
      writeFileSync(args[args.indexOf("-trace-log") + 1], JSON.stringify({ template: path.join(dir, "good-one.yaml"), error: "none" }));
      return { stdout: "", stderr: "" };
    });
    const r = await runCustomNuclei("https://example.com", [
      { template_id: "good-one", yaml: yaml("good-one") },
      { template_id: "offsite", yaml: yaml("offsite", '"http://evil.example/"') },
      { template_id: "id-mismatch", yaml: yaml("someone-elses") },
    ]);
    expect(seen).toEqual(["good-one.yaml"]);
    expect(r).toMatchObject({ status: "completed", ran: ["good-one"], skipped: ["offsite", "id-mismatch"] });
  });

  it("does not run nuclei at all when nothing validates", async () => {
    const r = await runCustomNuclei("https://example.com", [{ template_id: "offsite", yaml: yaml("offsite", '"http://evil.example/"') }]);
    expect(exec).not.toHaveBeenCalled();
    expect(r).toEqual({ status: "completed", findings: [], ran: [], skipped: ["offsite"] });
  });

  it("returns only findings from the customer's own templates", async () => {
    exec.mockImplementation(async (_bin: string, args: string[]) => {
      const out = args[args.indexOf("-json-export") + 1];
      writeFileSync(out, JSON.stringify([
        { "template-id": "good-one", info: { name: "Found it", severity: "high" }, "matched-at": "https://example.com/x" },
        { "template-id": "not-ours", info: { name: "Stray", severity: "critical" } },
      ]));
      return { stdout: "", stderr: "" };
    });
    const r = await runCustomNuclei("https://example.com", [{ template_id: "good-one", yaml: yaml("good-one") }]);
    expect(r.status === "completed" && r.findings).toEqual([{ severity: "high", title: "Found it", detail: "Matched at: https://example.com/x", templateId: "good-one" }]);
  });

  it("reports a missing binary as not_configured and any other failure as an error, without throwing", async () => {
    exec.mockRejectedValueOnce(Object.assign(new Error("spawn nuclei ENOENT"), { code: "ENOENT" }));
    expect((await runCustomNuclei("https://example.com", [{ template_id: "good-one", yaml: yaml("good-one") }])).status).toBe("not_configured");
    exec.mockRejectedValueOnce(new Error("timed out"));
    expect((await runCustomNuclei("https://example.com", [{ template_id: "good-one", yaml: yaml("good-one") }])).status).toBe("error");
  });

  it("reports results it can't read as an error, never as nothing found", async () => {
    nuclei([{ id: "good-one" }], '[{"template-id": "good-o');
    expect((await runCustomNuclei("https://example.com", [{ template_id: "good-one", yaml: yaml("good-one") }])).status).toBe("error");
  });

  it("counts a template as run only when the site answered every request it sent", async () => {
    nuclei([{ id: "clean" }, { id: "clean" }, { id: "flaky" }, { id: "flaky", error: "i/o timeout" }]);
    // "refused" never appears: nuclei wouldn't load it, and says nothing about that.
    const r = await runCustomNuclei("https://example.com", saved("clean", "flaky", "refused"));
    expect(r).toEqual({ status: "completed", findings: [], ran: ["clean"], skipped: ["flaky", "refused"] });
  });

  it.each<[string, Sent[]]>([
    ["the site never answered", [{ id: "good-one", error: "connection refused" }]],
    ["nuclei refused every template", []],
  ])("is an error, not a clean run, when %s", async (_why, sent) => {
    nuclei(sent);
    expect((await runCustomNuclei("https://example.com", saved("good-one"))).status).toBe("error");
  });

  it("vouches for nothing once nuclei may have given up on the site", async () => {
    nuclei([{ id: "clean" }, ...Array.from({ length: 30 }, () => ({ id: "flaky", error: "i/o timeout" }))]);
    expect((await runCustomNuclei("https://example.com", saved("clean", "flaky"))).status).toBe("error");
  });

  it("keeps what was found even when no template can be vouched for", async () => {
    nuclei([{ id: "good-one", error: "i/o timeout" }], [{ "template-id": "good-one", info: { name: "Found it", severity: "high" } }]);
    expect(await runCustomNuclei("https://example.com", saved("good-one"))).toMatchObject({ status: "completed", findings: [{ templateId: "good-one" }], ran: [] });
  });

  it("is an error when the request log is missing or damaged", async () => {
    exec.mockResolvedValue({ stdout: "", stderr: "" });
    expect((await runCustomNuclei("https://example.com", saved("good-one"))).status).toBe("error");
    exec.mockImplementation(async (_bin: string, args: string[]) => {
      writeFileSync(args[args.indexOf("-trace-log") + 1], '{"template": "good');
      return { stdout: "", stderr: "" };
    });
    expect((await runCustomNuclei("https://example.com", saved("good-one"))).status).toBe("error");
  });

  it("gives nuclei an author where the saved template has none, and changes nothing else", async () => {
    const written: Record<string, string> = {};
    exec.mockImplementation(async (_bin: string, args: string[]) => {
      const dir = args[args.indexOf("-t") + 1];
      for (const f of readdirSync(dir)) written[f] = readFileSync(path.join(dir, f), "utf8");
      return { stdout: "", stderr: "" };
    });
    const signed = yaml("has-author").replace("  severity:", "  author: jo\n  severity:");
    const rows = [...saved("no-author"), { template_id: "has-author", yaml: signed }];
    await runCustomNuclei("https://example.com", rows);
    expect(written["no-author.yaml"]).toBe(yaml("no-author").replace("  name:", "  author: customer\n  name:"));
    expect(written["has-author.yaml"]).toBe(signed);
    expect(rows[0].yaml).toBe(yaml("no-author"));
  });

  it("writes the templates readable by the worker only", async () => {
    let mode = 0;
    exec.mockImplementation(async (_bin: string, args: string[]) => {
      const dir = args[args.indexOf("-t") + 1];
      mode = (await import("node:fs")).statSync(path.join(dir, "good-one.yaml")).mode & 0o077;
      expect(readFileSync(path.join(dir, "good-one.yaml"), "utf8")).toContain("good-one");
      return { stdout: "", stderr: "" };
    });
    await runCustomNuclei("https://example.com", [{ template_id: "good-one", yaml: yaml("good-one") }]);
    // POSIX only; Windows reports permissive modes for every file.
    if (process.platform !== "win32") expect(mode).toBe(0);
  });
});
