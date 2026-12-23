// The public site's menus, shared by the header and footer so the two can't
// drift apart. Products come from products.ts.
import { visibleProducts } from "./products";

export type NavLink = { href: string; label: string; description?: string };
export type NavFlags = { threatWatch: boolean; showThreats: boolean };

export function productLinks({ threatWatch }: Pick<NavFlags, "threatWatch">): NavLink[] {
  return visibleProducts({ threatWatch }).map((p) => ({ href: p.href, label: p.name, description: p.tagline }));
}

export const FREE_CHECK_LINK: NavLink = { href: "/check", label: "Free website check", description: "A quick look at any site, with no account" };

/** Pages for one kind of organisation. In the header only; the footer leaves them out to stay short. */
const SECTOR_LINKS: NavLink[] = [
  { href: "/churches", label: "Churches and charities", description: "Donation pages, volunteers and shared logins" },
  { href: "/tourism", label: "Tourism and hospitality", description: "Bookings, guest data and confirmation emails" },
  { href: "/local-trades", label: "Local trades", description: "Quote forms, invoice fraud and old websites" },
];

const AGENCIES: NavLink = { href: "/agencies", label: "Agencies and MSPs", description: "Watch up to 15 client sites, under your brand" };
const CYBER_ESSENTIALS: NavLink = { href: "/cyber-essentials", label: "Cyber Essentials readiness", description: "Check yourself against the five controls" };
const WEB_CHECK: NavLink = { href: "/web-check-alternative", label: "NCSC Web Check alternative", description: "What to use now it has been retired" };
const SERVICES: NavLink = { href: "/services", label: "All services", description: "Reviews and help from an engineer" };

export const SOLUTION_LINKS: NavLink[] = [...SECTOR_LINKS, AGENCIES, CYBER_ESSENTIALS, WEB_CHECK, SERVICES];
export const FOOTER_SOLUTION_LINKS: NavLink[] = [AGENCIES, CYBER_ESSENTIALS, WEB_CHECK, SERVICES];

export function resourceLinks({ showThreats }: Pick<NavFlags, "showThreats">): NavLink[] {
  return [
    { href: "/what-we-check", label: "What we check", description: "Every automated check, listed in full" },
    { href: "/sample-reports", label: "Sample reports", description: "What your results will look like" },
    // Only while the public advisory pages are on; they 404 otherwise.
    ...(showThreats ? [{ href: "/threats", label: "Threat advisories", description: "Current threats, and what to do about them" }] : []),
    { href: "/blog", label: "Blog", description: "Security news for small businesses" },
    { href: "/ai-threats", label: "AI-driven threats", description: "How automated attacks work" },
    { href: "/docs/ci", label: "CI/CD integration", description: "Scan from your build pipeline" },
    { href: "/sbom", label: "Software inventory (SBOM)", description: "List every package your code depends on" },
  ];
}

/** True when `href` is the current page or a parent of it. */
export function isCurrent(pathname: string | null, href: string): boolean {
  return pathname === href || (pathname ?? "").startsWith(`${href}/`);
}
