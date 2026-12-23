import type { Metadata } from "next";
import Link from "next/link";
import { BadgeCheck, BellRing, FileText, ListOrdered, ShieldCheck, Wrench, type LucideIcon } from "lucide-react";
import ProductPreview from "@/components/ProductPreview";
import { ProductCard } from "@/components/product-site/ProductCards";
import { ProductIcon } from "@/components/product-site/ProductIcon";
import { CtaLink } from "@/components/product-site/ProductSite";
import { visibleProducts } from "@/lib/products";
import { threatWatchEnabled } from "@/lib/threatWatch/config";
import { cn } from "@/lib/utils";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

export const metadata: Metadata = {
  title: "Hebrides Cyber: website security for UK small businesses",
  description:
    "Find the weak spots in your website, see what to fix first, and know when a new threat affects you. One security platform for UK small businesses, from £20 a month.",
  // A page's `alternates` replaces the layout's, so the feed is repeated here.
  alternates: { canonical: "/", types: { "application/rss+xml": `${SITE_URL}/feed.xml` } },
};

// Every entry must describe something built and on sale (OT-14, docs/PRODUCTS.md).
const FEATURES: { icon: LucideIcon; title: string; body: string }[] = [
  { icon: ListOrdered, title: "Know what to fix first", body: "Open problems across all your sites are ranked, with flaws that attackers are already using at the top." },
  { icon: Wrench, title: "Fixes you can follow", body: "Every finding explains what it means and how to fix it, with steps for your platform where we have them." },
  { icon: BellRing, title: "Told when it matters", body: "An email when a critical problem appears. Slack and Microsoft Teams alerts on Pro and Agency." },
  { icon: FileText, title: "Reports you can share", body: "PDF reports, share links and CSV or JSON exports for your IT supplier, insurer or board." },
  { icon: ShieldCheck, title: "Mapped to the standards", body: "Findings are matched to Cyber Essentials, OWASP Top 10, CIS Controls, ISO 27001 and others. Matched to, not certified by." },
  { icon: BadgeCheck, title: "Checks you can inspect", body: "We publish the full list of what we test, and we only run full scans on sites you have proved you own." },
];

const AUDIENCES = [
  { href: "/scanner", title: "Small businesses", body: "Look after your own website without needing a security team." },
  { href: "/churches", title: "Churches and charities", body: "Protect donation pages, shared logins and your good name." },
  { href: "/tourism", title: "Tourism and hospitality", body: "Keep bookings and guest details safe through the season." },
  { href: "/agencies", title: "Agencies and MSPs", body: "Watch up to 15 client sites, with reports under your brand." },
];

export default function HomePage() {
  const threatWatch = threatWatchEnabled();
  const products = visibleProducts({ threatWatch });
  return (
    <div className="bg-cyberbg text-cybertext">
      {/* Hero */}
      <section className="relative overflow-hidden px-4 py-16 text-center sm:px-6 sm:py-24">
        <div className="bg-grid pointer-events-none absolute inset-0 opacity-60" />
        <div className="relative">
          <h1 className="mx-auto max-w-3xl text-4xl font-bold leading-tight sm:text-5xl">
            Find the weak spots in your website. Fix what matters first.
          </h1>
          <p className="mx-auto mt-6 max-w-2xl text-lg text-cybertext/80">
            Hebrides Cyber is one security platform for UK small businesses. Scan your own sites{threatWatch ? ", see whether new threats affect you," : ""} or
            have an engineer review it all for you.
          </p>
          {/* A plain GET form, so it works without JavaScript: /check runs the
              check for ?url= on arrival (InstantCheck's initialUrl). */}
          <form action="/check" method="get" className="mx-auto mt-10 flex max-w-xl flex-col gap-3 sm:flex-row">
            <label htmlFor="hero-check-url" className="sr-only">
              Your website address
            </label>
            <input
              id="hero-check-url"
              name="url"
              type="text"
              inputMode="url"
              autoComplete="url"
              required
              maxLength={253}
              placeholder="yourbusiness.co.uk"
              className="flex-1 rounded-md border border-cyberborder bg-cyberbg px-4 py-3 text-base text-cybertext placeholder:text-cybermuted/70 focus-visible:border-neon focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-neon/40"
            />
            <button type="submit" className="rounded-md bg-neon px-6 py-3 font-semibold text-cyberbg transition-opacity hover:opacity-90">
              Check my site free
            </button>
          </form>
          <p className="mt-3 text-sm text-cybermuted">
            Results in seconds, no account needed. Or{" "}
            <Link href="#products" className="font-semibold text-neon">
              explore our products
            </Link>
            .
          </p>
        </div>
      </section>

      {/* The NCSC retired its free Web Check and Mail Check services on
          31 March 2026; people searching for a replacement land here. */}
      <section aria-label="NCSC Web Check replacement" className="border-y border-cyberborder bg-cyberpanel px-6 py-4 text-center text-sm text-cybertext/80">
        Used the NCSC&apos;s Web Check or Mail Check? Both were retired on 31 March 2026.{" "}
        <Link href="/web-check-alternative" className="font-semibold text-neon hover:underline">
          See what replaces them →
        </Link>
      </section>

      <section id="products" aria-labelledby="products-heading" className="mx-auto max-w-6xl scroll-mt-4 px-4 py-16 sm:px-6">
        <Heading id="products-heading" title="Choose where to start" intro="Each product answers a different question. They share one account, so you can add another when you need it." />
        <div className={cn("grid gap-5", products.length === 3 ? "lg:grid-cols-3" : "md:grid-cols-2", products.length > 3 && "xl:grid-cols-4")}>
          {products.map((p) => (
            <ProductCard key={p.id} product={p} />
          ))}
        </div>
      </section>

      <section aria-labelledby="together-heading" className="border-y border-cyberborder bg-cyberpanel py-16">
        <div className="mx-auto max-w-6xl px-4 sm:px-6">
          <Heading
            id="together-heading"
            title="How they work together"
            intro="Scan results are shared, so nothing is entered twice. You don't need every product, and you can stop at any step."
          />
          <ol className={cn("grid gap-8", products.length === 3 ? "md:grid-cols-3" : "md:grid-cols-2", products.length > 3 && "lg:grid-cols-4")}>
            {products.map((p, i) => (
              <li key={p.id} className="border-t-2 border-neon/60 pt-4">
                <p className="flex items-center gap-2 text-sm text-cybermuted">
                  <ProductIcon id={p.id} className="size-4 text-neon" />
                  {p.name}
                </p>
                <h3 className="mt-2 text-lg font-bold">
                  {i + 1}. {p.step}
                </h3>
                <p className="mt-1 text-sm leading-relaxed text-cybertext/80">{TOGETHER[p.id]}</p>
              </li>
            ))}
          </ol>
        </div>
      </section>

      {/* Device mockups of the real dashboard, with illustrative data. */}
      <section aria-labelledby="features-heading" className="mx-auto max-w-6xl px-4 py-16 sm:px-6">
        <Heading id="features-heading" title="What you get" intro="Written for the person who has to act on it, not just the person who runs the server." />
        <ProductPreview />
        <ul className="mt-12 grid gap-x-8 gap-y-8 sm:grid-cols-2 lg:grid-cols-3">
          {FEATURES.map(({ icon: Icon, title, body }) => (
            <li key={title} className="flex gap-4">
              <Icon className="mt-1 size-5 shrink-0 text-neon" aria-hidden="true" />
              <div>
                <h3 className="font-semibold">{title}</h3>
                <p className="mt-1 text-sm leading-relaxed text-cybermuted">{body}</p>
              </div>
            </li>
          ))}
        </ul>
        <p className="mt-10 text-center text-sm text-cybermuted">
          See <Link href="/what-we-check" className="text-neon">everything we check</Link> or read a{" "}
          <Link href="/sample-reports" className="text-neon">sample report</Link>.
        </p>
      </section>

      <section aria-labelledby="audience-heading" className="border-t border-cyberborder py-16">
        <div className="mx-auto max-w-6xl px-4 sm:px-6">
          <Heading id="audience-heading" title="Who it's for" />
          <ul className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {AUDIENCES.map((a) => (
              <li key={a.href}>
                <Link href={a.href} className="block h-full rounded-lg border border-cyberborder bg-cyberpanel p-5 transition-colors hover:border-neon/50">
                  <span className="font-semibold text-neon">
                    {a.title} <span aria-hidden="true">→</span>
                  </span>
                  <span className="mt-2 block text-sm leading-relaxed text-cybermuted">{a.body}</span>
                </Link>
              </li>
            ))}
          </ul>
          <p className="mt-6 text-center text-sm text-cybermuted">
            Need hands-on help instead? See{" "}
            <Link href="/services" className="text-neon">
              all our services
            </Link>
            .
          </p>
        </div>
      </section>

      <section aria-labelledby="cta-heading" className="border-t border-cyberborder bg-cyberpanel px-4 py-16 text-center sm:px-6">
        <h2 id="cta-heading" className="text-2xl font-bold sm:text-3xl">
          Your first full scan is free
        </h2>
        <p className="mx-auto mt-3 max-w-xl text-cybertext/80">
          Create an account, prove you own the site, and run it. Paid plans start at £20 a month if you want us to keep watching.
        </p>
        <div className="mt-7 flex flex-wrap justify-center gap-3">
          <CtaLink href="/signup">Create a free account</CtaLink>
          <CtaLink href="/pricing" variant="secondary">
            See pricing
          </CtaLink>
        </div>
      </section>
    </div>
  );
}

// Each line describes a hand-over that exists in the code: Threat Watch reads
// stored scan results (and shows its answers in the scan report), and a Lookout
// report is drafted from the same ranked findings.
const TOGETHER = {
  scanner: "Scans your verified sites and keeps a record of every problem, from first seen to fixed.",
  "threat-watch": "Compares each new threat with those scan results, and shows the answer in your scan report too.",
  lookout: "An engineer starts from the same ranked findings, then decides what matters for your business.",
  exploit: "Tests, with your written authorisation, whether a weakness could really be used.",
} as const;

function Heading({ id, title, intro }: { id: string; title: string; intro?: string }) {
  return (
    <div className="mx-auto mb-10 max-w-2xl text-center">
      <h2 id={id} className="text-3xl font-bold">
        {title}
      </h2>
      {intro && <p className="mt-3 text-cybertext/80">{intro}</p>}
    </div>
  );
}
