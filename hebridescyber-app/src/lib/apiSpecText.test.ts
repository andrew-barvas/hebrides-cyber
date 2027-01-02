import { describe, expect, it } from "vitest";
import { parseSpecText } from "./apiSpecText";

const read = (text: string) => {
  const r = parseSpecText(text);
  return r.ok ? r.spec : r.error;
};

describe("parseSpecText", () => {
  it("reads JSON and YAML into the same thing", () => {
    const spec = { openapi: "3.0.1", paths: { "/a": { get: { responses: { "200": { description: "ok" } } } } } };
    expect(read(JSON.stringify(spec))).toEqual(spec);
    expect(read("openapi: 3.0.1\npaths:\n  /a:\n    get:\n      responses:\n        200:\n          description: ok\n")).toEqual(spec);
    expect(read(`\ufeff${JSON.stringify(spec)}`)).toEqual(spec);
  });

  it("keeps a version written without quotes as text", () => {
    expect(read("swagger: 2.0\npaths: {}")).toMatchObject({ swagger: "2.0" });
    expect(read("openapi: 3.1\npaths: {}")).toMatchObject({ openapi: "3.1" });
  });

  it("follows YAML anchors", () => {
    expect(read("x: &r {description: ok}\na: *r\n")).toEqual({ x: { description: "ok" }, a: { description: "ok" } });
  });

  it("says where a mistake is", () => {
    expect(read("openapi: 3.0.1\npaths:\n  - [unclosed\n")).toMatch(/couldn't read .*line \d/i);
  });

  it.each([["words", "just some words"], ["a list", "- a\n- b"], ["nothing", "  "], ["a web page", "<!doctype html><html></html>"]])("refuses %s", (_n, text) => {
    expect(read(text)).toMatch(/couldn't read/i);
  });

  it("refuses YAML that unfolds into something huge, or into itself", () => {
    const bomb = ["a: &a [x,x,x,x,x,x,x,x,x]", ...["b", "c", "d", "e", "f", "g", "h"].map((k, i) => `${k}: &${k} [${Array(9).fill(`*${"abcdefg"[i]}`).join(",")}]`)].join("\n");
    expect(read(bomb)).toMatch(/couldn't read/i);
    expect(read("a: &a\n  b: *a\n")).toMatch(/couldn't read/i);
  });
});
