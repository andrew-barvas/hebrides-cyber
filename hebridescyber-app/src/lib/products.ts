// The products Hebrides Cyber sells, in one place: the header menu, footer
// and "related products" all read this list, so a product is named and
// described the same way everywhere. Facts come from docs/PRODUCTS.md; every
// claim must match built code (OT-14).
//
// Exploit is in the list but hidden until it launches. It follows the same
// switch as its page (`indexable` in productSites.ts), so the owner's launch
// decision (OT-13, OT-51) turns it on everywhere at once. Threat Watch follows
// THREAT_WATCH_ENABLED, which only the server can read, so callers pass it in.
import { PRODUCT_SITES } from "./productSites";

export type ProductId = "scanner" | "lookout" | "threat-watch" | "exploit";

export type Product = {
  id: ProductId;
  name: string;
  href: string;
  /** One line, for menus. */
  tagline: string;
};

const ALL_PRODUCTS: readonly Product[] = [
  {
    id: "scanner",
    name: "Scanner",
    href: "/scanner",
    tagline: "Find weaknesses in your websites and see how to fix them",
  },
  {
    id: "threat-watch",
    name: "Threat Watch",
    href: "/threat-watch",
    tagline: "See whether newly exploited flaws affect your business",
  },
  {
    id: "lookout",
    name: "Lookout",
    href: "/lookout",
    tagline: "An engineer reviews what you have exposed and reports back",
  },
  {
    id: "exploit",
    name: "Exploit",
    href: "/exploit",
    tagline: "Authorised penetration testing, within a signed scope",
  },
];

/** The products to show a visitor, in order. Unlaunched and switched-off ones are left out. */
export function visibleProducts({ threatWatch }: { threatWatch: boolean }): readonly Product[] {
  return ALL_PRODUCTS.filter((p) => {
    if (p.id === "threat-watch") return threatWatch;
    const site = PRODUCT_SITES.find((s) => s.path === p.href);
    return site ? site.indexable : true;
  });
}
