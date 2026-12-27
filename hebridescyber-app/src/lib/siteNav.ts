// The public site's menus, shared by the header and footer so the two can't
// drift apart. Products come from products.ts.
import { visibleProducts, type ProductId } from "./products";

export type NavLink = {
  href: string;
  label: string;
  description?: string;
  /** Set on a product's link: menus show its icon and price. */
  product?: ProductId;
  price?: string;
};
export type NavFlags = { threatWatch: boolean; showThreats: boolean };

export function productLinks({ threatWatch }: Pick<NavFlags, "threatWatch">): NavLink[] {
  return visibleProducts({ threatWatch }).map((p) => ({ href: p.href, label: p.name, description: p.tagline, product: p.id, price: p.price }));
}

export const FREE_CHECK_LINK: NavLink = { href: "/check", label: "Free website check" };

/** The same page, as the call to action at the foot of the Products menu. */
export const FREE_CHECK_CTA = {
  href: FREE_CHECK_LINK.href,
  heading: "How does your website look?",
  text: "Get an instant check. No account needed.",
  button: "Check my site free",
};

/**
 * By the job to be done, not by trade or place: the product is sold everywhere.
 * /churches, /tourism and /local-trades still work for sending to someone
 * directly, but nothing here links to them and search engines are told to skip
 * them. /agencies is a live plan's page, reached the same way.
 */
export const SOLUTION_LINKS: NavLink[] = [
  { href: "/docs/ci", label: "CI/CD security gates", description: "For GitHub, GitLab, Jenkins, Azure DevOps and Bitbucket" },
  { href: "/sbom", label: "Software supply chain", description: "SBOMs with known vulnerabilities flagged on every package" },
  { href: "/cyber-essentials", label: "Cyber Essentials readiness", description: "Readiness and evidence across all five controls" },
  { href: "/web-check-alternative", label: "NCSC Web Check alternative", description: "Scheduled external checks, now Web Check has retired" },
  { href: "/services", label: "Expert services", description: "Security reviews and hands-on remediation support" },
];

export function resourceLinks({ showThreats }: Pick<NavFlags, "showThreats">): NavLink[] {
  return [
    { href: "/what-we-check", label: "What we check", description: "Every automated check, listed in full" },
    { href: "/sample-reports", label: "Sample reports", description: "What your results will look like" },
    // Only while the public advisory pages are on; they 404 otherwise.
    ...(showThreats ? [{ href: "/threats", label: "Threat advisories", description: "Current threats, and what to do about them" }] : []),
    { href: "/blog", label: "Blog", description: "Security news in plain English" },
    { href: "/ai-threats", label: "AI-driven threats", description: "How automated attacks work" },
    { href: "/docs/api", label: "API reference", description: "Every route, with what to send and what comes back" },
    { href: "/how-scoring-works", label: "How scoring works", description: "What takes points off, and what doesn't" },
  ];
}

/** True when `href` is the current page or a parent of it. */
export function isCurrent(pathname: string | null, href: string): boolean {
  return pathname === href || (pathname ?? "").startsWith(`${href}/`);
}
