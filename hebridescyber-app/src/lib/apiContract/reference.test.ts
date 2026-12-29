import { describe, expect, it } from "vitest";
import { z } from "zod";
import { OPERATIONS, buildOpenApi, toSchema } from "./openapi";
import { fields, referenceGroups, typeText } from "./reference";

const rows = (schema: z.ZodType) => fields(toSchema(schema) as Parameters<typeof fields>[0]).map((f) => [f.name, f.type, f.required, f.description]);

describe("the reference", () => {
  it("has every route once, under a heading that names it", () => {
    const groups = referenceGroups(OPERATIONS);
    expect(groups.flatMap((g) => g.entries.map((e) => e.id)).sort()).toEqual(OPERATIONS.map((o) => o.id).sort());
    expect(groups.map((g) => g.id)).not.toContain("more");
    expect(referenceGroups([{ ...OPERATIONS[0], path: "/api/v1/new-thing" }]).map((g) => g.id)).toEqual(["more"]);
  });

  it("lists only public v1 routes", () => {
    for (const g of referenceGroups(OPERATIONS)) for (const e of g.entries) expect(e.path).toMatch(/^\/api\/v1\//);
  });

  it("puts every type into words, never [object Object] or undefined", () => {
    const all = referenceGroups(OPERATIONS).flatMap((g) => g.entries).flatMap((e) => [...e.params, ...e.body, ...e.response]);
    expect(all.length).toBeGreaterThan(200);
    for (const f of all) expect(`${f.name} ${f.type} ${f.description}`).not.toMatch(/undefined|\[object|any value or any value|9007199254740991/);
  });

  it("names inner fields by their path, and says what is optional or can be null", () => {
    expect(
      rows(
        z.object({
          site: z.object({ name: z.string().describe("Its name.") }).nullable(),
          list: z.array(z.object({ level: z.enum(["high", "low"]), count: z.number().int().nullable() })),
          tags: z.array(z.string()).optional(),
          done: z.literal(true),
        }),
      ),
    ).toEqual([
      ["site", "object, or null", true, ""],
      ["site.name", "text", true, "Its name."],
      ["list", "list of objects", true, ""],
      ["list[].level", "one of high, low", true, ""],
      ["list[].count", "whole number, or null", true, ""],
      ["tags", "list of text", false, ""],
      ["done", "always true", true, ""],
    ]);
  });

  it("gives limits and defaults", () => {
    expect(typeText({ type: "integer", minimum: 1, maximum: 100 })).toBe("whole number, 1 to 100");
    expect(typeText({ type: "integer", minimum: 0 })).toBe("whole number, 0 or more");
    const list = referenceGroups().flatMap((g) => g.entries).find((e) => e.id === "listScans")!;
    expect(list.params.find((p) => p.name === "limit")).toMatchObject({ place: "query", type: "whole number, 1 to 100; 20 unless you say", required: false });
    const scan = referenceGroups().flatMap((g) => g.entries).find((e) => e.id === "getScan")!;
    expect(scan.params[0]).toMatchObject({ place: "path", name: "id", required: true });
  });

  it("lists optional headers, on the page and in the file", () => {
    const create = referenceGroups().flatMap((g) => g.entries).find((e) => e.id === "createScan")!;
    expect(create.headers).toMatchObject([{ name: "Idempotency-Key", type: "text, up to 200 characters", required: false }]);
    const doc = buildOpenApi("https://x.test") as { paths: Record<string, Record<string, { parameters: unknown[] }>> };
    expect(doc.paths["/api/v1/scans"].post.parameters).toMatchObject([{ in: "header", name: "Idempotency-Key", required: false }]);
  });
});
