import { existsSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { visibleProducts } from "./products";
import { PRODUCT_SITES } from "./productSites";
import { FOOTER_SOLUTION_LINKS, FREE_CHECK_LINK, SOLUTION_LINKS, isCurrent, productLinks, resourceLinks } from "./siteNav";

const ids = (threatWatch: boolean) => visibleProducts({ threatWatch }).map((p) => p.id);

describe("visibleProducts", () => {
  it("lists the live products in order", () => {
    expect(ids(true)).toEqual(["scanner", "threat-watch", "lookout"]);
  });

  it("leaves Threat Watch out while it is switched off", () => {
    expect(ids(false)).toEqual(["scanner", "lookout"]);
  });

  // Not marketed until OT-13 and OT-51 are signed off. Launching flips `indexable` in productSites.ts.
  it("keeps Exploit hidden for as long as its page is kept out of search", () => {
    const exploit = PRODUCT_SITES.find((s) => s.path === "/exploit")!;
    expect(ids(true).includes("exploit")).toBe(exploit.indexable);
  });
});

describe("site menus", () => {
  it("link only to pages that exist", () => {
    const links = [...productLinks({ threatWatch: true }), FREE_CHECK_LINK, ...SOLUTION_LINKS, ...FOOTER_SOLUTION_LINKS, ...resourceLinks({ showThreats: true })];
    for (const { href } of links) expect(existsSync(path.join(process.cwd(), "src/app", href, "page.tsx")), href).toBe(true);
  });

  it("matches a page and its children, not a shared prefix", () => {
    expect(isCurrent("/lookout/sample", "/lookout")).toBe(true);
    expect(isCurrent("/threats", "/threat")).toBe(false);
    expect(isCurrent(null, "/pricing")).toBe(false);
  });
});
