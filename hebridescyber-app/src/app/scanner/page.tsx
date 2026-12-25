import type { Metadata } from "next";
import { RelatedProducts } from "@/components/product-site/ProductCards";
import { CtaLink, FaqList, FeatureCard, MockWindow, SectionHeading, SectionNav, StepList, Tick } from "@/components/product-site/ProductSite";
import { threatWatchEnabled } from "@/lib/threatWatch/config";

// Scanner: the self-serve product. Facts come from docs/PRODUCTS.md ("Scanner")
// and prices from /pricing; every claim maps to built code (OT-14).

export const metadata: Metadata = {
  title: "Scanner: website security scanning for UK businesses — Hebrides Cyber",
  description:
    "Automated security checks of the websites you own, with a score, plain-English findings and steps to fix each one. First scan free, then from £20 a month.",
  alternates: { canonical: "/scanner" },
};

const SECTIONS = [
  { href: "#checks", label: "What it checks" },
  { href: "#how-it-works", label: "How it works" },
  { href: "#results", label: "What you receive" },
  { href: "#plans", label: "Plans" },
  { href: "#faq", label: "FAQ" },
];

const CHECKS = [
  { title: "Secure connections", body: "Whether your certificate is valid and about to expire, and whether visitors can be served weak or outdated encryption (TLS)." },
  { title: "Email spoofing", body: "Whether SPF, DKIM and DMARC are set up, so that criminals can't easily send email that looks like it came from you." },
  { title: "Browser protections", body: "Security headers and cookie settings that tell browsers to block common attacks on your visitors." },
  { title: "Files left in public", body: "Backups, configuration files, code repositories and storage buckets that anyone could download." },
  { title: "Software with known flaws", body: "Out-of-date website software, plugins and code libraries, matched against public lists of known vulnerabilities (CVEs)." },
  { title: "Forgotten addresses", body: "Subdomains you may have lost track of, expiring certificates on them, and ones an outsider could take over." },
];

const STEPS = [
  { title: "Create an account", body: "Sign in with a link sent to your email. No card is needed for your first scan." },
  { title: "Prove you own the site", body: "Add a DNS record or upload a small file. We never scan a site this way until its owner has verified it." },
  { title: "Run the scan", body: "Results usually arrive in 3 to 5 minutes. Larger sites take longer." },
  { title: "Work through the list", body: "Start at the top, follow the steps, and let the next scan confirm what is fixed." },
];

const PLANS = [
  { name: "Basic", price: "£20", items: ["1 site", "Weekly scans", "Critical-finding alerts"] },
  { name: "Pro", price: "£35", items: ["Up to 3 sites", "Daily scans", "Code and dependency checks", "Slack and Teams alerts"] },
  { name: "Agency", price: "£75", items: ["Up to 15 sites", "Daily scans", "Teams and roles", "Reports under your brand"] },
];

const FAQ = [
  { q: "Will a scan slow down or break my site?", a: "Scans you start yourself only read what is already public. Scheduled scans on a paid plan can also run active checks, which send more requests; you choose how thorough they are for each site." },
  { q: "What is the difference between this and the free website check?", a: "The free check looks at encryption, security headers and email settings on any site, in seconds. The free scan needs an account and proof that you own the site, then looks much further, including exposed files, outdated software and open network ports. Scheduled scans on a paid plan can also run active checks, which go deeper." },
  { q: "Does a good score mean my site is secure?", a: "No. It means we didn't find the problems we look for. A scanner can't judge how your business works or spot every flaw, so treat it as regular maintenance rather than a guarantee." },
  { q: "Is this a penetration test?", a: "No. A penetration test is a person trying to break in, under contract. Scanner is automated and runs all year round." },
];

function ReportMockup() {
  const rows = [
    { sev: "Critical", tone: "text-danger", item: "Database backup can be downloaded", note: "Known file location, publicly readable" },
    { sev: "High", tone: "text-danger", item: "Website plugin has a known flaw", note: "Attackers are using this one" },
    { sev: "Medium", tone: "text-warning", item: "Email can be spoofed", note: "No DMARC policy" },
  ];
  return (
    <MockWindow title="scanner · shop.example.com · latest scan">
      <div className="flex items-baseline justify-between gap-3">
        <p>
          <span className="text-4xl font-bold text-warning">68</span>
          <span className="text-cybermuted"> / 100, Fair</span>
        </p>
        <p className="text-sm text-neon">Up 6 since last scan</p>
      </div>
      <p className="mt-5 text-sm font-semibold">Fix these first</p>
      <ul className="mt-2 divide-y divide-cyberborder text-sm">
        {rows.map((r) => (
          <li key={r.item} className="py-3">
            <span className={`mr-2 font-semibold ${r.tone}`}>{r.sev}</span>
            {r.item}
            <span className="block text-xs text-cybermuted">{r.note}</span>
          </li>
        ))}
      </ul>
    </MockWindow>
  );
}

export default function ScannerPage() {
  return (
    <div className="bg-cyberbg text-cybertext">
      <section className="relative overflow-hidden border-b border-cyberborder">
        <div className="bg-grid pointer-events-none absolute inset-0 opacity-40" />
        <div className="relative mx-auto grid max-w-6xl items-center gap-10 px-4 py-16 sm:px-6 lg:grid-cols-2 lg:py-24">
          <div>
            <p className="mb-2 text-sm font-semibold text-neon">Scanner by Hebrides Cyber</p>
            <h1 className="text-4xl font-bold leading-tight sm:text-5xl">See what is wrong with your website, and how to put it right.</h1>
            <p className="mt-5 text-lg leading-relaxed text-cybertext/80">
              Scanner checks the websites you own for security weaknesses, on a schedule. It explains each one in plain English and tells you which to fix first.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <CtaLink href="/signup">Run your first scan free</CtaLink>
              <CtaLink href="/sample-reports" variant="secondary">
                See a sample report
              </CtaLink>
            </div>
            <p className="mt-4 text-sm text-cybermuted">For business owners, web developers and IT suppliers.</p>
          </div>
          <ReportMockup />
        </div>
      </section>

      <SectionNav label="Scanner sections" items={SECTIONS} />

      <div className="mx-auto max-w-6xl px-4 sm:px-6">
        <section id="checks" aria-labelledby="checks-heading" className="scroll-mt-16 py-16">
          <SectionHeading id="checks-heading" overline="coverage" title="What it checks" intro="The problems that let attackers in most easily, and that most owners can't see for themselves." />
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {CHECKS.map((c) => (
              <FeatureCard key={c.title} title={c.title}>
                {c.body}
              </FeatureCard>
            ))}
          </div>
          <div className="mt-6">
            <CtaLink href="/what-we-check" variant="secondary">
              Read the full list of checks
            </CtaLink>
          </div>
        </section>

        <section id="how-it-works" aria-labelledby="how-heading" className="scroll-mt-16 pb-16">
          <SectionHeading id="how-heading" overline="getting started" title="How it works" />
          <StepList steps={STEPS} />
        </section>

        <section id="results" aria-labelledby="results-heading" className="scroll-mt-16 pb-16">
          <SectionHeading id="results-heading" overline="your results" title="What you receive" />
          <ul className="grid gap-x-8 gap-y-3 text-cybertext/80 sm:grid-cols-2">
            <Tick>A score out of 100, with its history</Tick>
            <Tick>Each finding&apos;s severity, meaning and fix</Tick>
            <Tick>A ranked list across all of your sites</Tick>
            <Tick>What is new, still open, fixed or back again since last time</Tick>
            <Tick>A PDF report and a remediation pack to hand to your developer</Tick>
            <Tick>CSV and JSON exports, and tickets in Jira, Linear, ServiceNow or GitHub</Tick>
          </ul>
        </section>

        <section id="plans" aria-labelledby="plans-heading" className="scroll-mt-16 pb-16">
          <SectionHeading id="plans-heading" overline="pricing" title="Start free, then pay monthly" intro="Your first scan is free. A plan keeps scanning and alerts you when something changes." />
          <div className="grid gap-4 sm:grid-cols-3">
            {PLANS.map((p) => (
              <div key={p.name} className="rounded-xl border border-cyberborder bg-cyberpanel p-6">
                <h3 className="font-semibold">{p.name}</h3>
                <p className="mt-2">
                  <span className="text-3xl font-bold">{p.price}</span>
                  <span className="text-cybermuted"> / month</span>
                </p>
                <ul className="mt-4 space-y-2 text-sm text-cybertext/80">
                  {p.items.map((i) => (
                    <Tick key={i}>{i}</Tick>
                  ))}
                </ul>
              </div>
            ))}
          </div>
          <div className="mt-6">
            <CtaLink href="/pricing">Compare plans and subscribe</CtaLink>
          </div>
        </section>

        <section id="faq" aria-labelledby="faq-heading" className="scroll-mt-16 pb-16">
          <SectionHeading id="faq-heading" overline="questions" title="Frequently asked" />
          <FaqList items={FAQ} />
        </section>

        <RelatedProducts current="scanner" threatWatch={threatWatchEnabled()} />

        <section aria-labelledby="cta-heading" className="pb-20">
          <div className="rounded-xl border border-neon/30 bg-cyberpanel p-8 text-center">
            <h2 id="cta-heading" className="text-2xl font-bold">
              Find out how your site does
            </h2>
            <p className="mx-auto mt-3 max-w-xl text-cybertext/80">Run your first scan free, or try the quick check first. It needs no account.</p>
            <div className="mt-6 flex flex-wrap justify-center gap-3">
              <CtaLink href="/signup">Create a free account</CtaLink>
              <CtaLink href="/check" variant="secondary">
                Try the quick check
              </CtaLink>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
