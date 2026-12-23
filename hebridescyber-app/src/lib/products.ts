// The products Hebrides Cyber sells, in one place: the header menu, footer,
// homepage and "related products" all read this list, so a product is named and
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
  /** The stage of the job this product does, in one verb. */
  step: string;
  /** The customer's question that this product answers. */
  question: string;
  /** One line, for menus. */
  tagline: string;
  /** Two sentences at most, for cards. */
  summary: string;
  benefits: readonly string[];
  /** How it's bought. */
  price: string;
  cta: string;
};

const ALL_PRODUCTS: readonly Product[] = [
  {
    id: "scanner",
    name: "Scanner",
    href: "/scanner",
    step: "Discover",
    question: "What is wrong with my website?",
    tagline: "Find weaknesses in your websites and see how to fix them",
    summary: "Automated checks of the websites you own, on a schedule. Each problem comes with a severity, a plain-English explanation and the steps to fix it.",
    benefits: ["A score out of 100, tracked over time", "The most urgent fixes ranked first", "Weekly or daily scans, depending on plan"],
    price: "From £20 a month. First scan free.",
    cta: "Explore Scanner",
  },
  {
    id: "threat-watch",
    name: "Threat Watch",
    href: "/threat-watch",
    step: "Monitor",
    question: "Does this new threat affect me?",
    tagline: "See whether newly exploited flaws affect your business",
    summary: "A short list of the major threats worth acting on, each compared with what your own scans have found. You get an email when you look exposed.",
    benefits: ["Plain-English advice for each threat", "Your sites checked against it", "Fixes tracked until they're confirmed, on Pro and up"],
    price: "Included with every paid plan",
    cta: "Explore Threat Watch",
  },
  {
    id: "lookout",
    name: "Lookout",
    href: "/lookout",
    step: "Prioritise",
    question: "Can someone tell me what matters?",
    tagline: "An engineer reviews what you have exposed and reports back",
    summary: "A managed review of everything the internet can see of your business. We run the checks, and a named engineer writes your report and talks you through it.",
    benefits: ["Daily checks of your whole estate", "A written report, monthly or quarterly", "Review calls with the engineer who wrote it"],
    price: "From £149 a month",
    cta: "Explore Lookout",
  },
  {
    id: "exploit",
    name: "Exploit",
    href: "/exploit",
    step: "Prove",
    question: "Could an attacker actually use this?",
    tagline: "Authorised penetration testing, within a signed scope",
    summary: "A contracted penetration test of the systems you own. An engineer confirms which weaknesses an attacker could really use.",
    benefits: ["A written scope and authorisation", "An agreed testing window", "An engineer-written report"],
    price: "Quoted per engagement",
    cta: "Explore Exploit",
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
