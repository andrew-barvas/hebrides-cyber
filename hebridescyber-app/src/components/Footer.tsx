import Link from "next/link";
import { CookieSettingsButton } from "./CookieConsent";
import { statusPageUrl } from "@/lib/statusPage";
import { FOOTER_SOLUTION_LINKS, FREE_CHECK_LINK, productLinks, resourceLinks, type NavLink } from "@/lib/siteNav";

// Layout follows the pattern security vendors' sites share (Intruder,
// Detectify, Pentest-Tools, Huntress, compared 2026-11-02): a brand block with
// a one-line description and a contact address, a few titled link columns,
// and a bottom bar with the copyright and the legal links. The links are shared
// with the header (src/lib/siteNav.ts). The sector landing pages (/tourism,
// /churches, /local-trades) are left out on purpose; the header's Solutions menu
// reaches them.

const companyLinks: NavLink[] = [
  { href: "/contact", label: "Contact" },
  { href: "/trust", label: "Trust and security" },
];

// E-23 (docs/ENHANCEMENTS.md): /privacy was previously reachable only from
// the dashboard (behind login) and the cookie-consent banner — a public
// privacy policy unreachable from the public site is a straightforward
// compliance defect. /terms is new alongside it (E-09/BETA-B1).
const legalLinks = [
  { href: "/privacy", label: "Privacy Policy" },
  { href: "/terms", label: "Terms of Service" },
];

const CONTACT_EMAIL = "hello@hebridescyber.co.uk";

const linkClass = "hover:text-neon transition-colors";

function LinkColumn({ title, links }: { title: string; links: NavLink[] }) {
  return (
    <nav aria-label={title}>
      <h2 className="mb-3 font-mono text-xs uppercase tracking-wider text-cybertext">
        <span aria-hidden="true" className="text-neon">
          //{" "}
        </span>
        {title}
      </h2>
      <ul className="space-y-2">
        {links.map(({ href, label }) => (
          <li key={href}>
            <Link href={href} className={linkClass}>
              {label}
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}

/** `showThreats`: the public advisory pages are on. `threatWatch`: the Threat Watch product is on. */
export default function Footer({ showThreats = false, threatWatch = false }: { showThreats?: boolean; threatWatch?: boolean }) {
  const status = statusPageUrl();
  return (
    <footer className="border-t border-cyberborder bg-cyberbg text-sm text-cybermuted">
      <div className="mx-auto grid max-w-6xl gap-8 px-4 py-10 sm:px-6 sm:grid-cols-2 lg:grid-cols-5">
        <div>
          <Link href="/" className="font-mono text-base font-bold text-cybertext">
            <span aria-hidden="true" className="text-neon">
              &gt;{" "}
            </span>
            Hebrides_Cyber
          </Link>
          <p className="mt-3 max-w-xs">
            One security platform for UK small businesses, with fixes in plain English.
          </p>
          <a href={`mailto:${CONTACT_EMAIL}`} className={`mt-3 inline-block ${linkClass}`}>
            {CONTACT_EMAIL}
          </a>
        </div>
        <LinkColumn title="Products" links={[...productLinks({ threatWatch }), FREE_CHECK_LINK, { href: "/pricing", label: "Pricing" }]} />
        <LinkColumn title="Solutions" links={FOOTER_SOLUTION_LINKS} />
        <LinkColumn title="Resources" links={resourceLinks({ showThreats })} />
        <LinkColumn title="Company" links={companyLinks} />
      </div>
      <div className="border-t border-cyberborder">
        <div className="mx-auto flex max-w-6xl flex-col gap-3 px-4 py-5 sm:px-6 sm:flex-row sm:items-center sm:justify-between">
          <p className="font-mono">
            <span aria-hidden="true" className="text-neon">$</span>{" "}
            &copy; {new Date().getFullYear()} Hebrides Cyber — Scotland
          </p>
          <nav aria-label="Legal" className="flex flex-wrap gap-x-5 gap-y-2">
            {legalLinks.map(({ href, label }) => (
              <Link key={href} href={href} className={linkClass}>
                {label}
              </Link>
            ))}
            {/* The privacy policy (section 2e) promises this control: withdrawing
                consent has to be as easy as giving it. */}
            <CookieSettingsButton className={linkClass} />
            {status && (
              <a href={status} target="_blank" rel="noopener noreferrer" className={linkClass}>
                Status
              </a>
            )}
          </nav>
        </div>
      </div>
    </footer>
  );
}
