import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { RelatedProducts } from "@/components/product-site/ProductCards";
import { CtaLink, FaqList, FeatureCard, MockWindow, SectionHeading, SectionNav, StepList } from "@/components/product-site/ProductSite";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { showAdvisoryLinks } from "@/lib/threatWatch/advisoryNav";
import { threatWatchEnabled } from "@/lib/threatWatch/config";

// Threat Watch: the product page. The public advisories themselves are at
// /threats. Facts, verdict names and the plan split come from
// docs/THREAT-WATCH.md (§3, §14); describe only what is built (OT-14), and never
// say a customer is "safe". 404s while THREAT_WATCH_ENABLED is off, like the
// board it describes.

export const metadata: Metadata = {
  title: "Threat Watch: see which new threats affect you — Hebrides Cyber",
  description:
    "The major threats worth acting on, in plain English, compared with what your own scans have found. Alerts when you look exposed. Included with every paid plan.",
  alternates: { canonical: "/threat-watch" },
};

const SECTIONS = [
  { href: "#what-you-get", label: "What you get" },
  { href: "#how-it-works", label: "How it works" },
  { href: "#answers", label: "The four answers" },
  { href: "#plans", label: "Plans" },
  { href: "#faq", label: "FAQ" },
];

const FEATURES = [
  { title: "A short list, not a firehose", body: "Your board shows the threats you may need to act on, and leaves out the rest." },
  { title: "How likely it is to be used", body: "Whether attackers are already using it, according to the US agency CISA's list, and how likely that is in the next 30 days (the EPSS score)." },
  { title: "What to do about it", body: "The vendor's fix, what to do if you can't update yet, and what to check afterwards." },
  { title: "Your sites, compared", body: "Each threat is matched with the software your scans have found on your verified sites." },
  { title: "Alerts when you look exposed", body: "By email on every plan. Pro and up can also send them to Slack, Teams or your own systems." },
  { title: "Fixes you can prove", body: "Assign the work, then ask us to look again. A fix is confirmed by evidence, not by ticking a box." },
];

const STEPS = [
  { title: "A new threat appears", body: "We watch CISA, the NCSC and vendor announcements. A person reviews each threat before it reaches your board." },
  { title: "We compare it with your scans", body: "Affected products and versions are matched with what your own scans have already found." },
  { title: "You get an answer", body: "If you look exposed, we email you with how to fix it. On Pro and up you also see exactly where, and the evidence." },
  { title: "You confirm the fix", body: "Once you've updated, ask for a recheck or wait for the next scan." },
];

const ANSWERS = [
  { name: "Exposed", body: "We found a version that is affected, set up in a way that matters." },
  { name: "Possibly exposed", body: "The software is there, but we can't tell whether it has been patched." },
  { name: "Not seen", body: "We looked and didn't find it. That isn't proof it's absent, only that we couldn't see it." },
  { name: "Couldn't check", body: "Something stopped us looking. We tell you what, rather than calling it clear." },
];

const PLAN_ROWS = [
  { label: "Threat list, advice and fixes", basic: true, pro: true, agency: true },
  { label: "Email alert when you look exposed", basic: true, pro: true, agency: true },
  { label: "Site-by-site answers, with the evidence", basic: false, pro: true, agency: true },
  { label: "Fix tracking and rechecks", basic: false, pro: true, agency: true },
  { label: "Slack, Teams and webhook alerts", basic: false, pro: true, agency: true },
  { label: "All your clients on one page", basic: false, pro: false, agency: true },
];

const FAQ = [
  { q: "How is this different from Scanner?", a: "Scanner looks at your sites and lists everything wrong with them. Threat Watch starts from the other end: something serious is in the news, and you want to know whether it affects you. It uses your scan results to answer." },
  { q: "Do I need to buy it separately?", a: "No. It comes with Basic, Pro and Agency, and with both Lookout plans. What each plan includes is in the table above." },
  { q: "Does it attack my systems to find out?", a: "No. It never sends attack traffic. It compares published details of the threat with information your scans have already collected." },
  { q: "Is this round-the-clock monitoring?", a: "No. It doesn't watch your network for intruders or respond to incidents. It tells you about known threats, and how quickly depends partly on how often your sites are scanned." },
];

function BoardMockup() {
  const rows = [
    { name: "Shop plugin takeover", severity: "Critical", verdict: "Exposed", tone: "text-danger", note: "1 site affected" },
    { name: "Mail server flaw", severity: "High", verdict: "Possibly exposed", tone: "text-warning", note: "Patch level unknown on 1 site" },
    { name: "Firewall login bypass", severity: "Critical", verdict: "Not seen", tone: "text-cybermuted", note: "3 sites checked" },
  ];
  return (
    <MockWindow title="threat watch · example.com">
      <ul className="divide-y divide-cyberborder text-sm">
        {rows.map((r) => (
          <li key={r.name} className="flex flex-wrap items-start justify-between gap-x-4 gap-y-1 py-3 first:pt-0 last:pb-0">
            <span>
              <span className="block font-semibold">{r.name}</span>
              <span className="text-xs text-cybermuted">Severity: {r.severity}</span>
            </span>
            <span className="sm:text-right">
              <span className={`block font-semibold ${r.tone}`}>{r.verdict}</span>
              <span className="text-xs text-cybermuted">{r.note}</span>
            </span>
          </li>
        ))}
      </ul>
    </MockWindow>
  );
}

function Included({ yes }: { yes: boolean }) {
  return yes ? <span className="font-semibold text-neon">Yes</span> : <span className="text-cybermuted">No</span>;
}

export default async function ThreatWatchPage() {
  if (!threatWatchEnabled()) notFound();
  // /threats has its own switch, and 404s when that is off.
  const advisories = await showAdvisoryLinks(supabaseAdmin);
  return (
    <div className="bg-cyberbg text-cybertext">
      <section className="relative overflow-hidden border-b border-cyberborder">
        <div className="bg-grid pointer-events-none absolute inset-0 opacity-40" />
        <div className="relative mx-auto grid max-w-6xl items-center gap-10 px-4 py-16 sm:px-6 lg:grid-cols-2 lg:py-24">
          <div>
            <p className="mb-2 text-sm font-semibold text-neon">Threat Watch by Hebrides Cyber</p>
            <h1 className="text-4xl font-bold leading-tight sm:text-5xl">When a new threat is in the news, know if it affects you.</h1>
            <p className="mt-5 text-lg leading-relaxed text-cybertext/80">
              Threat Watch explains the major threats in plain English, compares them with what your own scans have found, and tells you what to do.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <CtaLink href="/pricing">See plans</CtaLink>
              {advisories && (
                <CtaLink href="/threats" variant="secondary">
                  Read current advisories
                </CtaLink>
              )}
            </div>
            <p className="mt-4 text-sm text-cybermuted">Included with every paid plan, from £20 a month.</p>
          </div>
          <BoardMockup />
        </div>
      </section>

      <SectionNav label="Threat Watch sections" items={SECTIONS} />

      <div className="mx-auto max-w-6xl px-4 sm:px-6">
        <section id="what-you-get" aria-labelledby="features-heading" className="scroll-mt-16 py-16">
          <SectionHeading
            id="features-heading"
            overline="what you get"
            title="From headline to answer"
            intro="Thousands of security flaws are published every year, and most will never touch your business. What matters is which ones are being used, and whether you run the affected software."
          />
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
            {FEATURES.map((f) => (
              <FeatureCard key={f.title} title={f.title}>
                {f.body}
              </FeatureCard>
            ))}
          </div>
        </section>

        <section id="how-it-works" aria-labelledby="how-heading" className="scroll-mt-16 pb-16">
          <SectionHeading id="how-heading" overline="step by step" title="How it works" />
          <StepList steps={STEPS} />
        </section>

        <section id="answers" aria-labelledby="answers-heading" className="scroll-mt-16 pb-16">
          <SectionHeading id="answers-heading" overline="plain answers" title="The four answers you can get" intro="We never tell you that you're safe. We tell you what we saw, and how sure we are." />
          <dl className="grid gap-4 sm:grid-cols-2">
            {ANSWERS.map((a) => (
              <div key={a.name} className="rounded-lg border border-cyberborder bg-cyberpanel p-5">
                <dt className="font-semibold">{a.name}</dt>
                <dd className="mt-1 text-sm leading-relaxed text-cybermuted">{a.body}</dd>
              </div>
            ))}
          </dl>
        </section>

        <section id="plans" aria-labelledby="plans-heading" className="scroll-mt-16 pb-16">
          <SectionHeading id="plans-heading" overline="included" title="What each plan includes" intro="There is nothing extra to pay. Both Lookout plans include everything in the Pro column, and Lookout Assured includes the Agency column too." />
          <div className="overflow-x-auto rounded-lg border border-cyberborder bg-cyberpanel" tabIndex={0} role="region" aria-label="Threat Watch features by plan">
            <table className="w-full text-left text-sm">
              <caption className="sr-only">Threat Watch features by plan</caption>
              <thead>
                <tr className="border-b border-cyberborder">
                  <th scope="col" className="px-4 py-3 font-semibold">Feature</th>
                  <th scope="col" className="px-3 py-3 font-semibold">Basic</th>
                  <th scope="col" className="px-3 py-3 font-semibold">Pro</th>
                  <th scope="col" className="px-3 py-3 font-semibold">Agency</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-cyberborder">
                {PLAN_ROWS.map((r) => (
                  <tr key={r.label}>
                    <th scope="row" className="px-4 py-3 font-medium text-cybertext/90">{r.label}</th>
                    <td className="px-3 py-3"><Included yes={r.basic} /></td>
                    <td className="px-3 py-3"><Included yes={r.pro} /></td>
                    <td className="px-3 py-3"><Included yes={r.agency} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section id="faq" aria-labelledby="faq-heading" className="scroll-mt-16 pb-16">
          <SectionHeading id="faq-heading" overline="questions" title="Frequently asked" />
          <FaqList items={FAQ} />
        </section>

        <RelatedProducts current="threat-watch" threatWatch />

        <section aria-labelledby="cta-heading" className="pb-20">
          <div className="rounded-xl border border-neon/30 bg-cyberpanel p-8 text-center">
            <h2 id="cta-heading" className="text-2xl font-bold">
              Be ready for the next one
            </h2>
            <p className="mx-auto mt-3 max-w-xl text-cybertext/80">Add your sites now, so there are scan results to compare when a new threat appears.</p>
            <div className="mt-6 flex flex-wrap justify-center gap-3">
              <CtaLink href="/signup">Create a free account</CtaLink>
              <CtaLink href="/pricing" variant="secondary">
                See pricing
              </CtaLink>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
