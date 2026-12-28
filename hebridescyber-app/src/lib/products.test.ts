import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { visibleProducts } from "./products";
import { PRODUCT_SITES } from "./productSites";
import { FREE_CHECK_LINK, SOLUTION_LINKS, isCurrent, productLinks, resourceLinks } from "./siteNav";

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

describe("the prices beside each product", () => {
  const price = (id: string) => visibleProducts({ threatWatch: true }).find((p) => p.id === id)!.price;

  // The product pages write their prices out, so a change has to reach both.
  it("match the product pages", () => {
    expect(price("scanner")).toBe("From £20 a month");
    expect(price("lookout")).toBe("From £149 a month");
    const lookoutPage = readFileSync("src/app/lookout/page.tsx", "utf8");
    expect(lookoutPage).toContain(`scanner: "${price("scanner")}"`);
    expect(lookoutPage).toContain(`lookout: "${price("lookout")}"`);
    expect(price("threat-watch")).toBe("Included with every paid plan");
  });
});

describe("site menus", () => {
  it("link only to pages that exist", () => {
    const links = [...productLinks({ threatWatch: true }), FREE_CHECK_LINK, ...SOLUTION_LINKS, ...resourceLinks({ showThreats: true })];
    for (const { href } of links) expect(existsSync(path.join(process.cwd(), "src/app", href, "page.tsx")), href).toBe(true);
  });

  // Kept for sending to someone directly. A link from any page puts them back in front of everyone.
  it("no page links to the local sector pages, and search engines are told to skip them", () => {
    const sectors = ["churches", "tourism", "local-trades"];
    const files = readdirSync("src", { recursive: true, encoding: "utf8" }).filter((f) => /\.tsx?$/.test(f) && !/\.test\./.test(f));
    expect(files.length).toBeGreaterThan(500);
    const linking = files.filter((f) => sectors.some((s) => new RegExp(`(?:href|path)[=:]\\s*\\{?["'\`]/${s}\\b`).test(readFileSync(path.join("src", f), "utf8"))));
    expect(linking).toEqual([]);
    for (const s of sectors) expect(readFileSync(`src/app/${s}/page.tsx`, "utf8")).toContain("robots: { index: false, follow: false }");
  });

  it("lists no page twice", () => {
    const all = [...productLinks({ threatWatch: true }), FREE_CHECK_LINK, ...SOLUTION_LINKS, ...resourceLinks({ showThreats: true })].map((l) => l.href);
    expect(new Set(all).size).toBe(all.length);
  });

  it("matches a page and its children, not a shared prefix", () => {
    expect(isCurrent("/lookout/sample", "/lookout")).toBe(true);
    expect(isCurrent("/threats", "/threat")).toBe(false);
    expect(isCurrent(null, "/pricing")).toBe(false);
  });
});
