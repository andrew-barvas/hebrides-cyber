import type { Metadata } from "next";
import Link from "next/link";
import SiteCheckForm from "@/components/SiteCheckForm";
import { SOLUTION_LINKS } from "@/lib/siteNav";
import { CtaLink, FaqList, FeatureCard, MockWindow, SectionHeading } from "@/components/product-site/ProductSite";

// `alternates` replaces the layout's rather than adding to it, so the feed is named again.
export const metadata: Metadata = { alternates: { canonical: "/", types: { "application/rss+xml": "/feed.xml" } } };

// Claims rule (OT-14): every line here maps to built code or a live price on the
// day it ships. No customer quotes, logos, counts or "trusted by" until they are
// real and we have permission, and nothing about products that haven't launched.

const STEPS = [
  {
    n: "01",
    title: "Prove the site is yours",
    body: "Add your web address and confirm you own it, with a DNS record or a small file. We never scan a site this way until its owner has confirmed it.",
  },
  {
    n: "02",
    title: "We check it for you",
    body: "Every week on Basic, every day on Pro and Agency. You hear from us when something important changes.",
  },
  {
    n: "03",
    title: "Fix it, and we confirm",
    body: "Follow the steps, or pass them to whoever looks after your site. The next scan tells you whether the fix worked.",
  },
];

const FEATURES: { title: string; plan?: string; body: string }[] = [
  {
    title: "What to fix first",
    body: "Every problem comes with what it means and how to fix it, in order of urgency. Flaws that attackers are known to be using go to the top.",
  },
  {
    title: "Your email, not just your website",
    body: "We check the settings that stop other people sending email in your name, and explain what to change.",
  },
  {
    title: "API checks",
    body: "Upload your API's OpenAPI file and we check its endpoints for missing sign-in and exposed data. GraphQL is covered too.",
  },
  {
    title: "Security questionnaires",
    plan: "Pro and Agency",
    body: "Upload the spreadsheet or Word form an insurer or customer sent you. We draft answers from your own scan evidence for you to review.",
  },
  {
    title: "Kit Watch",
    plan: "Pro and Agency",
    body: "List your router, firewall and other office kit. We alert you when a flaw in one is known to be under attack, or it stops getting updates.",
  },
  {
    title: "Works with your tools",
    body: "Send a finding to Jira, Linear, ServiceNow or GitHub. Slack and Microsoft Teams alerts come with Pro and Agency.",
  },
];

// The homepage speaks to everyone, so not the page only UK organisations need.
const SOLUTIONS = SOLUTION_LINKS.filter((l) => l.href !== "/web-check-alternative");

const FAQ = [
  {
    q: "What does the free check do?",
    a: "It requests your home page and looks up public DNS records, the same as a browser or mail server would. You get a score and the main problems with your secure connection, security headers and email settings.",
  },
  {
    q: "What happens after the free check?",
    a: "Nothing, unless you want more. With a free account you can prove you own the site and run one free scan. It checks encryption, security headers, email settings, exposed files, outdated software and open ports. After that, plans start at £20 a month.",
  },
  {
    q: "Do I need to be technical?",
    a: "No. Each problem is explained in plain English. If someone else looks after your website, you can send them a link to the report.",
  },
  {
    q: "Is this a penetration test?",
    a: "No. These are automated checks, not a person trying to break in. If a contract or insurer asks for a penetration test, this won't meet that requirement.",
  },
  {
    q: "Will it make me Cyber Essentials certified?",
    a: "No. It helps you prepare and gives you evidence. An accredited certification body does the certifying.",
  },
  {
    q: "Can I cancel?",
    a: "Yes, at any time, from the billing page in your account. Your plan runs to the end of the period you've paid for.",
  },
];

function ExampleFinding() {
  return (
    <MockWindow title="report · example.com">
      <div className="flex flex-wrap items-center gap-2">
        <span className="rounded border border-danger/40 px-2 py-0.5 text-xs font-semibold uppercase text-danger">High</span>
        <h3 className="font-semibold">Anyone can send email that looks like it&apos;s from you</h3>
      </div>
      <dl className="mt-4 space-y-4 text-sm leading-relaxed">
        <div>
          <dt className="font-mono text-xs text-neon">What we found</dt>
          <dd className="mt-1 text-cybertext/80">Your domain has no DMARC record.</dd>
        </div>
        <div>
          <dt className="font-mono text-xs text-neon">Why it matters</dt>
          <dd className="mt-1 text-cybertext/80">
            A criminal could send your customers a fake invoice from your address, and their mail provider has no instruction to stop it.
          </dd>
        </div>
        <div>
          <dt className="font-mono text-xs text-neon">How to fix it</dt>
          <dd className="mt-1 text-cybertext/80">
            Add this TXT record where you manage your domain, then read the reports before making it stricter:
            <code className="mt-2 block overflow-x-auto rounded-md border border-cyberborder bg-cyberbg px-3 py-2 font-mono text-xs">
              _dmarc.example.com&nbsp; &quot;v=DMARC1; p=none; rua=mailto:you@example.com&quot;
            </code>
          </dd>
        </div>
      </dl>
    </MockWindow>
  );
}

function ProductCard({ name, price, who, children, href, cta }: { name: string; price: string; who: string; children: string; href: string; cta: string }) {
  return (
    <div className="flex flex-col rounded-xl border border-cyberborder bg-cyberpanel p-6">
      <h3 className="text-xl font-bold">{name}</h3>
      <p className="mt-1 text-sm text-cybermuted">{who}</p>
      <p className="mt-4 text-cybertext/80">
        From <span className="font-mono text-3xl font-bold text-neon">{price}</span> a month
      </p>
      <p className="mb-6 mt-4 flex-1 text-sm leading-relaxed text-cybertext/80">{children}</p>
      <div>
        <CtaLink href={href} variant="secondary">
          {cta}
        </CtaLink>
      </div>
    </div>
  );
}

export default function HomePage() {
  return (
    <div className="bg-cyberbg text-cybertext">
      <section className="relative overflow-hidden px-6 py-14 text-center sm:py-24">
        <div className="bg-grid pointer-events-none absolute inset-0 opacity-60" />
        <div className="relative">
          <h1 className="mx-auto max-w-3xl text-balance text-3xl font-bold sm:text-5xl">
            Find out what&apos;s wrong with your website&apos;s security, and what to fix first
          </h1>
          <p className="mx-auto mb-10 mt-6 max-w-2xl text-lg text-cybertext/80">
            We check your site every week or every day, explain each problem in plain English and confirm when it&apos;s fixed.
          </p>
          <SiteCheckForm id="hero-check-url" />
          <p className="mt-4 text-sm text-cybermuted">
            Results in seconds, no account needed.{" "}
            <Link href="/pricing" className="font-semibold text-neon underline-offset-2 hover:underline">
              Plans from £20 a month
            </Link>
          </p>
        </div>
      </section>

      <section aria-labelledby="example-heading" className="border-t border-cyberborder bg-cyberpanel/40 px-6 py-10 sm:py-16">
        <div className="mx-auto grid max-w-5xl items-center gap-10 lg:grid-cols-2">
          <div>
            <SectionHeading
              id="example-heading"
              overline="what you get"
              title="A clear answer, not a list of codes"
              intro="Each problem says what we found, why it matters to your business and exactly what to change."
            />
            <Link href="/sample-reports" className="font-semibold text-neon hover:underline">
              See sample reports <span aria-hidden="true">→</span>
            </Link>
          </div>
          <ExampleFinding />
        </div>
      </section>

      <section aria-labelledby="how-heading" className="px-6 py-10 sm:py-16">
        <div className="mx-auto max-w-5xl">
          <SectionHeading id="how-heading" overline="how it works" title="From web address to confirmed fix" />
          <ol className="grid gap-4 sm:grid-cols-3">
            {STEPS.map((s) => (
              <li key={s.n} className="rounded-lg border border-cyberborder bg-cyberpanel p-5">
                <span className="font-mono text-sm text-neon" aria-hidden="true">
                  {s.n}
                </span>
                <h3 className="mt-1 font-semibold">{s.title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-cybertext/70">{s.body}</p>
              </li>
            ))}
          </ol>
        </div>
      </section>

      <section aria-labelledby="products-heading" className="border-t border-cyberborder bg-cyberpanel/40 px-6 py-10 sm:py-16">
        <div className="mx-auto max-w-5xl">
          <SectionHeading id="products-heading" overline="choose" title="Watch it yourself, or have us do it" />
          <div className="grid gap-5 md:grid-cols-2">
            <ProductCard name="Scanner" price="£20" who="You look after your own sites" href="/pricing" cta="Compare plans">
              Automatic checks, a dashboard and alerts. We tell you what changed and what to fix first.
            </ProductCard>
            <ProductCard name="Lookout" price="£149" who="You want someone to tell you what matters" href="/lookout" cta="See Lookout">
              Daily checks of what the internet can see of your business. An engineer reads the results, writes the report and goes through it with you.
            </ProductCard>
          </div>
        </div>
      </section>

      <section aria-labelledby="features-heading" className="px-6 py-10 sm:py-16">
        <div className="mx-auto max-w-5xl">
          <SectionHeading id="features-heading" overline="in the scanner" title="More than a website score" />
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {FEATURES.map((f) => (
              <FeatureCard key={f.title} title={f.title}>
                <p>{f.body}</p>
                {f.plan && <p className="mt-3 font-mono text-xs text-neon">{f.plan}</p>}
              </FeatureCard>
            ))}
          </div>
          <Link href="/what-we-check" className="mt-6 inline-block font-semibold text-neon hover:underline">
            Everything we check, and what we can&apos;t <span aria-hidden="true">→</span>
          </Link>
        </div>
      </section>

      <section aria-labelledby="solutions-heading" className="border-t border-cyberborder bg-cyberpanel/40 px-6 py-10 sm:py-16">
        <div className="mx-auto max-w-5xl">
          <SectionHeading
            id="solutions-heading"
            overline="solutions"
            title="Start with what you need to do"
            intro={
              <>
                Our{" "}
                <Link href="/trust" className="text-neon underline underline-offset-2">
                  trust page
                </Link>{" "}
                says how we protect your data and which certifications we do and don&apos;t hold.
              </>
            }
          />
          <ul className="flex flex-wrap gap-3">
            {SOLUTIONS.map((a) => (
              <li key={a.href}>
                <Link
                  href={a.href}
                  className="inline-block rounded-md border border-cyberborder bg-cyberpanel px-4 py-2.5 text-sm font-medium transition-colors hover:border-neon hover:text-neon"
                >
                  {a.label}
                </Link>
              </li>
            ))}
          </ul>
        </div>
      </section>

      <section aria-labelledby="faq-heading" className="px-6 py-10 sm:py-16">
        <div className="mx-auto max-w-3xl">
          <SectionHeading id="faq-heading" overline="questions" title="Common questions" />
          <FaqList items={FAQ} />
        </div>
      </section>

      <section aria-labelledby="cta-heading" className="relative overflow-hidden border-t border-cyberborder px-6 py-10 sm:py-16 text-center">
        <div className="bg-grid pointer-events-none absolute inset-0 opacity-40" />
        <div className="relative">
          <h2 id="cta-heading" className="mb-6 text-2xl font-bold sm:text-3xl">
            See how your site does
          </h2>
          <SiteCheckForm id="footer-check-url" />
          <p className="mt-4 text-sm text-cybermuted">
            Rather talk to someone?{" "}
            <Link href="/contact" className="font-semibold text-neon underline-offset-2 hover:underline">
              Get in touch
            </Link>
          </p>
        </div>
      </section>
    </div>
  );
}
