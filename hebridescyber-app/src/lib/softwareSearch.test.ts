import { describe, expect, it } from "vitest";
import { findParts, type SearchableList } from "./softwareSearch";

const none = { unidentified: 0, noVersion: 0, unsupported: 0, overLimit: 0 };
const list = (id: string, parts: string[], over: Partial<SearchableList> = {}): SearchableList => ({
  id, name: `List ${id}`, components: parts.map((p) => ({ e: "npm" as const, n: p.slice(0, p.lastIndexOf("@")), v: p.slice(p.lastIndexOf("@") + 1) })), skipped: none, result: null, ...over,
});
const found = (lists: SearchableList[], text: string) => findParts(lists, text).lists.map((l) => [l.id, l.parts.map((p) => `${p.n}@${p.v}`)]);

describe("findParts", () => {
  const lists = [list("a", ["lodash@4.17.20", "lodash.merge@4.6.2", "left-pad@1.0.0"]), list("b", ["express@4.0.0"]), list("c", ["@scope/Lodash-es@4.17.21", "lodash@3.10.1"])];

  it("finds a part in every list that has it, the exact name first", () => {
    expect(found(lists, " LODASH ")).toEqual([["a", ["lodash@4.17.20", "lodash.merge@4.6.2"]], ["c", ["lodash@3.10.1", "@scope/Lodash-es@4.17.21"]]]);
    expect(found(lists, "nothing")).toEqual([]);
  });

  it("takes a version, whole or the start of one", () => {
    expect(found(lists, "lodash@4.17.20")).toEqual([["a", ["lodash@4.17.20"]]]);
    expect(found(lists, "lodash 4")).toEqual([["a", ["lodash@4.17.20", "lodash.merge@4.6.2"]], ["c", ["@scope/Lodash-es@4.17.21"]]]);
    // 4.1 isn't the start of 4.17: it is another version.
    expect(found(lists, "lodash 4.1")).toEqual([]);
    expect(found(lists, "@scope/lodash-es")).toEqual([["c", ["@scope/Lodash-es@4.17.21"]]]);
  });

  it("says which are known to have flaws, and which lists can't be ruled out", () => {
    const got = findParts([
      list("a", ["lodash@4.17.20", "lodash@4.17.21"], { result: { affected: [{ e: "npm", n: "lodash", v: "4.17.20", flaws: ["GHSA-1"], fixed: "4.17.21" }] } }),
      list("b", ["express@4.0.0"], { skipped: { ...none, unidentified: 2 } }),
      list("c", ["express@4.0.0"], { skipped: { ...none, noVersion: 1 } }),
    ], "lodash");
    expect(got.lists[0].parts.map((p) => [p.v, p.flawed])).toEqual([["4.17.20", true], ["4.17.21", false]]);
    // Not checked yet: unknown, never "no flaws".
    expect(findParts([list("n", ["lodash@1.0.0"])], "lodash").lists[0].parts[0].flawed).toBeNull();
    expect(got.incomplete).toBe(2);
  });

  it("stops listing at a limit, and counts them all", () => {
    const got = findParts([list("a", Array.from({ length: 130 }, (_, i) => `pkg-${i}@1.0.0`))], "pkg");
    expect(got.lists[0].parts).toHaveLength(100);
    expect(got.total).toBe(130);
  });
});
