"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { ChevronDown, Menu, Moon, Sun, X } from "lucide-react";
import { reportSignIn } from "@/lib/browserMark";
import { mayHaveSupabaseSession } from "@/lib/supabase/sessionHint";
import { FREE_CHECK_CTA, FREE_CHECK_LINK, SOLUTION_LINKS, isCurrent, productLinks, resourceLinks, type NavLink } from "@/lib/siteNav";
import { NavMenu } from "@/components/site-nav/NavMenu";
import { ProductIcon } from "@/components/product-site/ProductIcon";
import { cn } from "@/lib/utils";

function ThemeToggle() {
  const [dark, setDark] = useState(true);

  useEffect(() => {
    setDark(document.documentElement.classList.contains("dark"));
  }, []);

  function toggle() {
    const next = !dark;
    setDark(next);
    if (next) {
      document.documentElement.classList.add("dark");
      localStorage.setItem("hc-theme", "dark");
    } else {
      document.documentElement.classList.remove("dark");
      localStorage.setItem("hc-theme", "light");
    }
  }

  return (
    <button
      onClick={toggle}
      aria-label={dark ? "Switch to light mode" : "Switch to dark mode"}
      className="flex items-center justify-center w-10 h-10 rounded-md border border-cyberborder text-cybertext/70 hover:text-neon hover:border-neon/50 transition-colors font-mono text-sm"
      title={dark ? "Light mode" : "Dark mode"}
    >
      {dark ? <Sun className="size-4" aria-hidden="true" /> : <Moon className="size-4" aria-hidden="true" />}
    </button>
  );
}

const ACCOUNT_LINKS: NavLink[] = [
  { href: "/account", label: "Account and billing" },
  { href: "/account/security", label: "Sign-in security" },
];
const ADMIN_LINK: NavLink = { href: "/admin", label: "Admin" };

/** `showThreats`: the public advisory pages are on. `threatWatch`: the Threat Watch product is on. */
export default function Header({ showThreats = false, threatWatch = false }: { showThreats?: boolean; threatWatch?: boolean }) {
  const router = useRouter();
  const pathname = usePathname();
  const [authed, setAuthed] = useState<boolean | null>(null);
  const [isAdmin, setIsAdmin] = useState(false);
  const [loadAuth, setLoadAuth] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const drawerRef = useRef<HTMLDivElement>(null);
  const menuButtonRef = useRef<HTMLButtonElement>(null);

  // Close mobile menu on route change
  useEffect(() => { setMenuOpen(false); }, [pathname]);

  // Close on outside click, or on Escape
  useEffect(() => {
    if (!menuOpen) return;
    function handler(e: MouseEvent) {
      if (drawerRef.current && !drawerRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
      }
    }
    function onKeyDown(e: KeyboardEvent) {
      if (e.key !== "Escape") return;
      setMenuOpen(false);
      menuButtonRef.current?.focus();
    }
    document.addEventListener("mousedown", handler);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", handler);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [menuOpen]);

  // The Supabase client is loaded only for a visitor who may have a session, so
  // signed-out visitors to public pages never download it. Re-checked on each
  // navigation: signing in on /login then moving on brings the cookie with it.
  // A sign-in in another tab shows up on this tab's next navigation.
  useEffect(() => {
    if (mayHaveSupabaseSession()) setLoadAuth(true);
    else if (!loadAuth) setAuthed(false);
  }, [pathname, loadAuth]);

  useEffect(() => {
    if (!loadAuth) return;
    let cancelled = false;
    let unsubscribe: (() => void) | undefined;

    (async () => {
      const [{ supabase }, { getSession }] = await Promise.all([
        import("@/lib/supabaseClient"),
        import("@/lib/auth"),
      ]);
      if (cancelled) return;

      async function refresh(session: import("@supabase/supabase-js").Session | null) {
        setAuthed(Boolean(session));
        if (!session) { setIsAdmin(false); return; }
        void reportSignIn(session.access_token);
        const { data } = await supabase.from("users").select("is_admin").eq("id", session.user.id).maybeSingle();
        setIsAdmin(Boolean(data?.is_admin));
      }
      getSession().then(refresh);
      const { data: subscription } = supabase.auth.onAuthStateChange((_event, session) => refresh(session));
      unsubscribe = () => subscription.subscription.unsubscribe();
    })();

    return () => {
      cancelled = true;
      unsubscribe?.();
    };
  }, [loadAuth]);

  async function handleSignOut() {
    const { signOut } = await import("@/lib/auth");
    await signOut();
    setMenuOpen(false);
    router.push("/");
  }

  const products = productLinks({ threatWatch });
  const resources = resourceLinks({ showThreats });
  const accountLinks = isAdmin ? [...ACCOUNT_LINKS, ADMIN_LINK] : ACCOUNT_LINKS;

  // Pathname-based, not session-based: a signed-in user browsing the
  // marketing site (reading /blog, checking /pricing before upgrading)
  // should still see full marketing nav — only the actual app shell
  // collapses it, since that's where a logged-in user with Dashboard/
  // Account/(Admin)/Sign-out already in the bar doesn't also need 5 more
  // marketing links crowding the same row. The wordmark logo above already
  // renders unconditionally on every route and already serves as the way
  // back to the marketing site, so nothing is added in the links' place.
  const isAppRoute = ["/dashboard", "/account", "/admin"].some(
    (p) => pathname === p || (pathname ?? "").startsWith(`${p}/`)
  );

  // Also shown before the session check answers: most visitors are signed out,
  // and the button shouldn't pop in late.
  const showCheck = !isAppRoute && !authed;

  return (
    <header className="border-b border-cyberborder bg-cyberbg text-cybertext" ref={drawerRef}>
      <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-3 sm:px-6 sm:py-4">
        {/* Logo */}
        <Link
          href="/"
          className="inline-flex items-center font-mono text-base font-bold tracking-tight text-cybertext sm:text-lg"
        >
          <span className="mr-2 text-neon" aria-hidden="true">&gt;</span>
          Hebrides<span className="text-neon" aria-hidden="true">_</span>Cyber
        </Link>

        {/* Desktop nav */}
        <nav aria-label="Main navigation" className="hidden items-center gap-5 text-sm font-medium text-cybertext/80 lg:flex">
          {!isAppRoute && (
            <>
              <NavMenu label="Products" links={products} cta={FREE_CHECK_CTA} pathname={pathname} />
              <NavMenu label="Solutions" links={SOLUTION_LINKS} pathname={pathname} wide />
              <TopLink href="/pricing" label="Pricing" pathname={pathname} />
              <NavMenu label="Resources" links={resources} pathname={pathname} wide />
              <TopLink href="/contact" label="Contact" pathname={pathname} />
            </>
          )}
          {authed && <TopLink href="/dashboard" label="Dashboard" pathname={pathname} />}
          {authed && (
            <NavMenu label="Account" links={accountLinks} pathname={pathname} align="right">
              <button
                type="button"
                onClick={handleSignOut}
                className="block w-full rounded-lg px-3 py-2 text-left font-semibold text-cybertext transition-colors hover:bg-cyberborder/50"
              >
                Sign out
              </button>
            </NavMenu>
          )}
          {authed === false && (
            <TopLink href="/login" label="Sign in" pathname={pathname} />
          )}
          {showCheck && (
            <Link href="/check" className="rounded-md bg-neon px-4 py-2 font-semibold text-cyberbg transition-opacity hover:opacity-90">
              Check my site free
            </Link>
          )}
          <ThemeToggle />
        </nav>

        {/* Below lg: always-visible controls */}
        <div className="flex items-center gap-2 lg:hidden">
          <ThemeToggle />
          <button
            ref={menuButtonRef}
            type="button"
            onClick={() => setMenuOpen((v) => !v)}
            aria-label={menuOpen ? "Close navigation menu" : "Open navigation menu"}
            aria-expanded={menuOpen}
            aria-controls="mobile-nav"
            className="flex h-10 w-10 items-center justify-center rounded-md border border-cyberborder text-cybertext/70 transition-colors hover:border-neon/50 hover:text-neon"
          >
            {menuOpen ? <X className="size-5" aria-hidden="true" /> : <Menu className="size-5" aria-hidden="true" />}
          </button>
        </div>
      </div>

      {/* Menu drawer below lg */}
      {menuOpen && (
        <nav id="mobile-nav" aria-label="Mobile navigation" className="border-t border-cyberborder bg-cyberbg lg:hidden">
          <div className="mx-auto max-w-6xl px-4 py-2 sm:px-6">
            {!isAppRoute && (
              <>
                <DrawerGroup label="Products" links={[...products, FREE_CHECK_LINK]} pathname={pathname} open />
                <DrawerGroup label="Solutions" links={SOLUTION_LINKS} pathname={pathname} />
                <DrawerGroup label="Resources" links={resources} pathname={pathname} />
                <DrawerLink href="/pricing" label="Pricing" pathname={pathname} />
                <DrawerLink href="/contact" label="Contact" pathname={pathname} />
              </>
            )}
            {authed && (
              <>
                <DrawerLink href="/dashboard" label="Dashboard" pathname={pathname} />
                {accountLinks.map((l) => (
                  <DrawerLink key={l.href} href={l.href} label={l.label} pathname={pathname} />
                ))}
                <button
                  type="button"
                  onClick={handleSignOut}
                  className="flex w-full items-center px-2 py-3 text-base font-medium text-cybertext/80 transition-colors hover:text-neon"
                >
                  Sign out
                </button>
              </>
            )}
            {showCheck && (
              <div className="pt-3">
                <Link
                  href="/check"
                  className="block w-full rounded-md bg-neon px-4 py-3 text-center text-base font-semibold text-cyberbg hover:opacity-90 transition-opacity"
                >
                  Check my site free
                </Link>
              </div>
            )}
            {authed === false && (
              <div className="grid py-3">
                <Link
                  href="/login"
                  className="flex items-center justify-center rounded-md border border-cyberborder px-4 py-3 font-semibold text-cybertext transition-colors hover:border-neon hover:text-neon"
                >
                  Sign in
                </Link>
              </div>
            )}
          </div>
        </nav>
      )}
    </header>
  );
}

type LinkProps = { href: string; label: string; pathname: string | null };

function TopLink({ href, label, pathname }: LinkProps) {
  return (
    <Link
      href={href}
      aria-current={pathname === href ? "page" : undefined}
      className={cn("py-2 transition-colors hover:text-neon", isCurrent(pathname, href) && "text-neon")}
    >
      {label}
    </Link>
  );
}

function DrawerLink({ href, label, pathname, nested = false }: LinkProps & { nested?: boolean }) {
  const current = pathname === href;
  return (
    <Link
      href={href}
      aria-current={current ? "page" : undefined}
      className={cn(
        "flex items-center py-3 text-base font-medium transition-colors hover:text-neon",
        nested ? "px-4" : "border-b border-cyberborder/50 px-2",
        current ? "text-neon" : "text-cybertext/80"
      )}
    >
      {label}
    </Link>
  );
}

/** A product in the drawer: its icon, name, price and one line about it. */
function DrawerProduct({ link, pathname }: { link: NavLink; pathname: string | null }) {
  const current = pathname === link.href;
  return (
    <Link href={link.href} aria-current={current ? "page" : undefined} className="flex gap-3 px-4 py-3 transition-colors hover:text-neon">
      {link.product && <ProductIcon id={link.product} className="mt-0.5 size-5 shrink-0 text-neon" />}
      <span className="block min-w-0 flex-1">
        <span className="flex flex-wrap items-baseline justify-between gap-x-3">
          <span className={cn("text-base font-medium", current ? "text-neon" : "text-cybertext")}>{link.label}</span>{" "}
          {link.price && <span className="text-xs font-medium text-neon">{link.price}</span>}
        </span>{" "}
        {link.description && <span className="mt-0.5 block text-sm text-cybermuted">{link.description}</span>}
      </span>
    </Link>
  );
}

/** A native <details>, so it is keyboard- and screen-reader-ready as it stands. Opens itself on the group holding this page. */
function DrawerGroup({ label, links, pathname, open = false }: { label: string; links: NavLink[]; pathname: string | null; open?: boolean }) {
  return (
    <details className="group border-b border-cyberborder/50" open={open || links.some((l) => isCurrent(pathname, l.href))}>
      <summary className="flex min-h-11 cursor-pointer list-none items-center justify-between px-2 py-3 text-base font-semibold text-cybertext [&::-webkit-details-marker]:hidden">
        {label}
        <ChevronDown className="size-4 transition-transform group-open:rotate-180" aria-hidden="true" />
      </summary>
      <div className="pb-2">
        {links.map((l) =>
          l.product ? (
            <DrawerProduct key={l.href} link={l} pathname={pathname} />
          ) : (
            <DrawerLink key={l.href} href={l.href} label={l.label} pathname={pathname} nested />
          )
        )}
      </div>
    </details>
  );
}
