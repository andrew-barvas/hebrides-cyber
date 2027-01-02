import type { Metadata } from "next";
import Link from "next/link";

export const metadata: Metadata = {
  title: "AI-Driven Cyber Threats — Hebrides Cyber",
  description:
    "Criminals now use AI agents to break into online shops with very little human help. How the attacks work, and what a security scan can and can't find first.",
  alternates: { canonical: "/ai-threats" },
};

// Every figure below is from this report, dated 22 September 2026. Check it
// again before changing one: $25 is the cost of a scan, not of a break-in.
const SOURCE = "https://gambit.security/blog-posts/autonomous-ai-agents-online-retailers-25-a-company";

type ThreatFact = {
  stat: string;
  label: string;
  detail: string;
};

const threatFacts: ThreatFact[] = [
  {
    stat: "$25",
    label: "Average cost of one completed scan",
    detail:
      "By the operator's own count, over 101 scans. The whole campaign probably cost $12,000 to $18,000 in AI fees.",
  },
  {
    stat: "600k+",
    label: "Payment card records stolen",
    detail:
      "All from two of the companies. At least 27 were broken into, some further than others.",
  },
  {
    stat: "1,951",
    label: "Prompts typed by the human operator",
    detail:
      "Across 260 sessions, so only a few for each target. The AI agents did the rest.",
  },
  {
    stat: "633 hrs",
    label: "Of scanning in nine days",
    detail:
      "146 deep scans of 138 systems between 23 and 31 August 2026, many running at the same time.",
  },
];

type DefencePoint = {
  icon: string;
  title: string;
  description: string;
};

const defencePoints: DefencePoint[] = [
  {
    icon: "🔍",
    title: "The openings attackers look for",
    description:
      "Exposed admin pages, known flaws in old software and weak settings make a break-in easier. Our automated checks look for these, so you can fix them first.",
  },
  {
    icon: "🛡️",
    title: "Header and configuration hardening",
    description:
      "Missing security headers (CSP, HSTS, X-Frame-Options) and misconfigured CORS policies are low-hanging fruit for automated agents. Every scan checks and grades these.",
  },
  {
    icon: "📦",
    title: "Outdated library and dependency detection",
    description:
      "Attack agents chain known CVEs in outdated JavaScript libraries, npm packages, and CMS plugins. Our scans fingerprint every detected technology and cross-reference against real vulnerability databases.",
  },
  {
    icon: "🔑",
    title: "Exposed secrets and configuration files",
    description:
      "Forgotten .env files, exposed git repositories, database backups, and debug endpoints are exactly what autonomous agents search for. We probe for 20+ common exposure patterns on every scan.",
  },
  {
    icon: "📧",
    title: "Email authentication (SPF, DKIM, DMARC)",
    description:
      "AI agents can automate phishing campaigns using spoofed emails. Proper SPF, DKIM, and DMARC configuration prevents domain impersonation. We check all three on every scan.",
  },
  {
    icon: "☁️",
    title: "Cloud posture and public storage",
    description:
      "Publicly accessible S3 buckets and Azure storage containers are trivial for automated tools to discover and exfiltrate. Our cloud posture scans catch these misconfigurations.",
  },
];

function StatCard({ fact }: { fact: ThreatFact }) {
  return (
    <div className="rounded-lg border border-cyberborder bg-cyberpanel p-5 text-center">
      <p className="text-3xl font-bold text-neon">{fact.stat}</p>
      <p className="mt-1 text-sm font-semibold text-cybertext">{fact.label}</p>
      <p className="mt-2 text-xs text-cybertext/60 leading-relaxed">{fact.detail}</p>
    </div>
  );
}

function DefenceCard({ point }: { point: DefencePoint }) {
  return (
    <div className="group rounded-lg border border-cyberborder bg-cyberpanel p-5 transition duration-200 hover:border-neon/50 hover:shadow-glowsm">
      <div className="flex items-start gap-3">
        <span className="text-xl shrink-0 mt-0.5">{point.icon}</span>
        <div>
          <h3 className="font-mono text-sm font-semibold text-neon">{point.title}</h3>
          <p className="mt-1.5 text-sm text-cybertext/70 leading-relaxed">{point.description}</p>
        </div>
      </div>
    </div>
  );
}

export default function AiThreatsPage() {
  return (
    <div className="bg-cyberbg min-h-screen text-cybertext">
      {/* Hero */}
      <div className="relative overflow-hidden border-b border-cyberborder px-6 py-20 text-center">
        <div className="bg-grid pointer-events-none absolute inset-0 opacity-40" />
        <div className="relative">
          <p className="mb-3 font-mono text-sm text-neon" aria-hidden="true">
            <span className="text-cybertext/60">$</span> alert --level=critical --source=ai-agent-campaign
          </p>
          <h1 className="mx-auto max-w-3xl text-4xl font-bold sm:text-5xl">
            Criminals are using AI agents to break into online shops
          </h1>
          <p className="mx-auto mt-4 max-w-2xl text-cybertext/70">
            In 2026, one campaign used three AI tools to break into at least 27 companies and steal
            over 600,000 payment card records. They include large firms: a Fortune 500 hospitality company
            and a major US airline. But when an attack costs this little, smaller
            businesses are worth trying too. Here&apos;s what you can do about it.
          </p>
          <div className="mt-8 flex flex-wrap justify-center gap-3">
            <Link
              href="/signup"
              className="rounded-md bg-neon px-6 py-2.5 text-sm font-semibold text-cyberbg shadow-glow hover:opacity-90"
            >
              Run a free scan
            </Link>
            <Link
              href="/what-we-check"
              className="rounded-md border border-cybertext/20 px-6 py-2.5 text-sm font-semibold text-cybertext hover:border-neon hover:text-neon"
            >
              See what we check
            </Link>
          </div>
        </div>
      </div>

      <div className="mx-auto max-w-4xl px-6 py-16">
        {/* The campaign */}
        <section className="mb-16">
          <p className="mb-1 font-mono text-xs text-neon/60">// the documented attack campaign</p>
          <h2 className="mb-4 text-2xl font-bold">What happened</h2>
          <p className="text-sm text-cybertext/70 leading-relaxed mb-6">
            The campaign began in July 2026 and mostly went after online shops. It used three
            open-source tools: Strix to find weaknesses, Cairn to break in, and Hermes to run the
            work. The figures here come from a report by{" "}
            <a href={SOURCE} target="_blank" rel="noopener noreferrer" className="text-neon hover:underline">
              Gambit Security
            </a>
            , dated 22 September 2026. It said then that the attacks were still going on, and that it
            had acted to take down the servers it found.
          </p>

          <div className="grid gap-4 sm:grid-cols-2">
            {threatFacts.map((f) => (
              <StatCard key={f.stat} fact={f} />
            ))}
          </div>
        </section>

        {/* How it works */}
        <section className="mb-16">
          <p className="mb-1 font-mono text-xs text-neon/60">// how autonomous AI attacks work</p>
          <h2 className="mb-4 text-2xl font-bold">The AI attack chain</h2>
          <div className="space-y-4">
            <div className="flex gap-4 items-start">
              <span className="shrink-0 w-8 h-8 rounded-full bg-neon/10 border border-neon/30 flex items-center justify-center text-neon text-sm font-bold">1</span>
              <div>
                <p className="text-sm font-semibold text-cybertext">Reconnaissance</p>
                <p className="text-sm text-cybertext/70">AI agents scan your website, identify technologies, find exposed endpoints, and map your attack surface &mdash; automatically, in minutes.</p>
              </div>
            </div>
            <div className="flex gap-4 items-start">
              <span className="shrink-0 w-8 h-8 rounded-full bg-neon/10 border border-neon/30 flex items-center justify-center text-neon text-sm font-bold">2</span>
              <div>
                <p className="text-sm font-semibold text-cybertext">Vulnerability discovery</p>
                <p className="text-sm text-cybertext/70">The agents test for injection, XSS, authentication bypass, exposed APIs, outdated libraries with known CVEs, and misconfigured security headers.</p>
              </div>
            </div>
            <div className="flex gap-4 items-start">
              <span className="shrink-0 w-8 h-8 rounded-full bg-neon/10 border border-neon/30 flex items-center justify-center text-neon text-sm font-bold">3</span>
              <div>
                <p className="text-sm font-semibold text-cybertext">Exploitation</p>
                <p className="text-sm text-cybertext/70">Once a vulnerability is found, the AI chains it with other weaknesses to gain access &mdash; installing payment skimmers, extracting databases, or establishing persistent backdoors.</p>
              </div>
            </div>
            <div className="flex gap-4 items-start">
              <span className="shrink-0 w-8 h-8 rounded-full bg-neon/10 border border-neon/30 flex items-center justify-center text-neon text-sm font-bold">4</span>
              <div>
                <p className="text-sm font-semibold text-cybertext">Data theft</p>
                <p className="text-sm text-cybertext/70">Payment card details, customer records, and credentials are extracted and sold. The tools run 24/7, targeting many businesses at once.</p>
              </div>
            </div>
          </div>
        </section>

        {/* What we detect */}
        <section className="mb-16">
          <p className="mb-1 font-mono text-xs text-neon/60">// how automated scanning defends you</p>
          <h2 className="mb-4 text-2xl font-bold">What our scans catch</h2>
          <p className="text-sm text-cybertext/70 leading-relaxed mb-6">
            Our automated Security Score scan looks for the exposed files, outdated software and weak
            settings that make an attack easier, so you can fix them. It doesn&apos;t attack your site, so
            it can&apos;t find every flaw an attacker could. For example, it doesn&apos;t test for
            SQL injection, which is how one of the break-ins in the report began.
          </p>

          <div className="grid gap-4 sm:grid-cols-2">
            {defencePoints.map((p) => (
              <DefenceCard key={p.title} point={p} />
            ))}
          </div>
        </section>

        {/* CTA */}
        <div className="rounded-xl border border-neon/30 bg-cyberpanel p-8 text-center">
          <p className="mb-1 font-mono text-xs text-neon/60">// don&apos;t wait for the attackers</p>
          <h2 className="mb-2 text-2xl font-bold">Find the easy openings on your site first</h2>
          <p className="mb-6 text-cybertext/70">
            Create a free account, prove you own your site and run one free scan. You&apos;ll get a
            report in plain English, with what to fix first.
          </p>
          <div className="flex flex-wrap justify-center gap-3">
            <Link
              href="/signup"
              className="rounded-md bg-neon px-6 py-2.5 text-sm font-semibold text-cyberbg shadow-glow hover:opacity-90"
            >
              Run a free scan
            </Link>
            <Link
              href="/contact"
              className="rounded-md border border-cybertext/20 px-6 py-2.5 text-sm font-semibold text-cybertext hover:border-neon hover:text-neon"
            >
              Ask a question first
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
