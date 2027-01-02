import type { Metadata } from "next";
import Link from "next/link";
import { activeTestingEnabled } from "@/lib/activeTesting";

export const metadata: Metadata = {
  title: "What We Check — Hebrides Cyber",
  description:
    "Every automated check Hebrides Cyber's Security Score scan runs, in full technical detail — TLS, headers, DNS, exposed files, cloud misconfig, CMS deep scans, and more.",
  alternates: { canonical: "/what-we-check" },
};

// Content mirrors the check categories in src/lib/scanners/index.ts's
// ScanResults/summariseResults — keep this in sync when a new scanner module
// is added there.
type CheckCategory = {
  id: string;
  icon: string;
  name: string;
  badge?: "Runs on every scan" | "Runs when detected" | "Scheduled scans" | "Optional (Agency)" | "Connected repository";
  desc: string;
  checks: string[];
};

const categories: CheckCategory[] = [
  {
    id: "tls",
    icon: "🔒",
    name: "TLS & Certificates",
    badge: "Runs on every scan",
    desc: "Confirms traffic is actually encrypted, and that the certificate and protocol backing that encryption are sound.",
    checks: [
      "HTTPS enforced (not just available)",
      "Weak protocol detection (TLS 1.0/1.1 still enabled)",
      "Certificate expiry — flagged inside 21 days, and expired certificates",
      "Certificates browsers refuse: self-signed, issued for a different hostname, or from an untrusted authority",
      "Incomplete certificate chains — the site works in Chrome but fails in Firefox, mobile apps and API clients",
      "Certificates on your other subdomains (found in Certificate Transparency logs) checked for expiry — up to 20 hosts, most recently used first",
      "HSTS presence and max-age adequacy (≥180 days)",
    ],
  },
  {
    id: "headers",
    icon: "🛡️",
    name: "Security Headers & CSP",
    badge: "Runs on every scan",
    desc: "Checks the response headers that stop a browser doing something dangerous with your content, even after everything else is right.",
    checks: [
      "OWASP-recommended header set (HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy…)",
      "Content-Security-Policy graded A–F — unsafe-inline, unsafe-eval, and wildcard sources all cost points",
      "Cookie flags: Secure, HttpOnly, SameSite",
      "CORS wildcard origin (Access-Control-Allow-Origin: *)",
      "Server/technology version disclosure in headers",
    ],
  },
  {
    id: "dns",
    icon: "📧",
    name: "DNS & Email Authentication",
    badge: "Runs on every scan",
    desc: "Whether your domain can be spoofed for phishing, and whether your certificate issuance is locked down.",
    checks: [
      "SPF record present and correctly scoped",
      "DKIM key discovery across the default selectors used by major providers, plus key strength, revocation, and testing-mode checks",
      "DMARC record present, and enforcement policy (none / quarantine / reject)",
      "MTA-STS policy published and enforced, for domains that receive mail",
      "TLS-RPT reporting address configured, so failed mail-TLS connections are visible",
      "CAA records restricting which CAs can issue certificates for your domain",
      "DNSSEC signing status",
    ],
  },
  {
    id: "exposure",
    icon: "📂",
    name: "Sensitive File Exposure",
    badge: "Runs on every scan",
    desc: "Probes for the specific files that leak credentials or source code when a deployment forgets to exclude them — with false-positive hardening (see below) so a catch-all SPA doesn't get flagged for everything.",
    checks: [
      "Git/SVN metadata (.git/HEAD, .git/config, .svn/entries)",
      "Environment files (.env, .env.production, .env.backup)",
      "Framework config (config.php, wp-config.php.bak, settings.py, database.yml)",
      "Backup archives and raw SQL dumps",
      "Debug/admin pages (phpinfo, server-status, Symfony profiler, Laravel Telescope)",
      "Credential files (.htpasswd, .htaccess) and application logs",
      "security.txt presence (credited, not penalised, when found)",
    ],
  },
  {
    id: "directory-listing",
    icon: "🗂️",
    name: "Directory Listing (Autoindex)",
    badge: "Runs on every scan",
    desc: "Looks for Apache/nginx directory browsing left switched on for uploads, backups, and log folders — scoped narrowly to genuine autoindex pages (an \"Index of /…\" title plus a Parent Directory link), not just any page that happens to load at a common path.",
    checks: [
      "/uploads/, /backup/, /files/, /media/, /downloads/ and similar common paths",
      "/logs/, /tmp/, /data/, /wp-content/uploads/",
      "Approximate file count when a listing is found",
    ],
  },
  {
    id: "cloud-misconfig",
    icon: "☁️",
    name: "Cloud Storage Misconfiguration",
    badge: "Runs on every scan",
    desc: "Extracts S3, Azure Blob, and GCS references from your own page source, then tests only those specific buckets for public listing. Never guesses bucket names — that would mean scanning infrastructure you don't own.",
    checks: [
      "S3 buckets referenced in your site — tested for public ListBucketResult",
      "Azure Blob containers — tested for public EnumerationResults",
      "GCS buckets — tested via the same S3-compatible listing check",
    ],
  },
  {
    id: "fingerprint",
    icon: "🔬",
    name: "Technology Fingerprinting",
    badge: "Runs on every scan",
    desc: "Passive, Wappalyzer-style identification of your stack from headers and page source — no active probing, just pattern matching on what's already public.",
    checks: [
      "40+ frameworks, CMSes, servers, CDNs, and third-party services detected",
      "Version extraction where the response reveals one",
      "Known-outdated major versions flagged (jQuery, Bootstrap, WordPress, Angular, PHP, Apache)",
    ],
  },
  {
    id: "ports",
    icon: "🔌",
    name: "Open Ports & Network Exposure",
    badge: "Runs on every scan",
    desc: "Direct, read-only TCP connection attempts to the 30 most security-relevant ports (no nmap, no service fingerprinting) — plus, separately, any CVEs Shodan's InternetDB already associates with your IP from its own prior internet-wide scanning.",
    checks: [
      "Administrative and database ports that shouldn't be public (SSH, RDP, MySQL, PostgreSQL, MongoDB, Redis)",
      "Risk-rated per port with the reason it matters",
    ],
  },
  {
    id: "ai-tools",
    icon: "🤖",
    name: "AI Tools Open to the Internet",
    badge: "Runs on every scan",
    desc: "Finds self-hosted AI tools that anyone can reach, on your site's own address and on the ports they use by default. We read only what each tool tells every visitor before sign-in: no sign-in attempts, and nothing stored in them is read.",
    checks: [
      "Ollama, Open WebUI and Flowise that can be used without signing in",
      "n8n and Open WebUI still waiting for someone to claim the first account",
      "Langflow versions with a flaw that is being used in attacks",
      "Open WebUI that lets anyone make an account",
    ],
  },
  {
    id: "playwright",
    icon: "🖥️",
    name: "Headless Browser & Page Health",
    badge: "Runs on every scan",
    desc: "Actually loads the page in a real browser engine, the way a visitor would — catches problems a plain HTTP fetch can't see.",
    checks: [
      "Page load status and health",
      "Mixed content — HTTP resources loaded on an HTTPS page",
      "Browser console errors",
    ],
  },
  {
    id: "recon",
    icon: "🛰️",
    name: "Reconnaissance",
    badge: "Runs on every scan",
    desc: "Passive intelligence gathering from public sources — nothing sent to your infrastructure beyond a standard page request.",
    checks: [
      "CVEs Shodan associates with your IP's exposed services",
      "Subdomains discovered via Certificate Transparency logs (crt.sh)",
    ],
  },
  {
    id: "takeover",
    icon: "🪝",
    name: "Dangling DNS & Subdomain Takeover",
    badge: "Runs on every scan",
    desc: "Subdomains still pointing at cloud resources you've deleted — which someone else could re-create to serve content on your domain. Detection only: we never try to claim anything.",
    checks: [
      "Your site and every subdomain in Certificate Transparency logs checked for CNAMEs to Azure, AWS, GitHub Pages, Heroku, Shopify and other providers",
      "Reported only with proof the resource is gone: the provider's name doesn't exist (NXDOMAIN), or the provider's own \"unclaimed\" page is served",
    ],
  },
  {
    id: "domain",
    icon: "🗓️",
    name: "Domain Registration",
    badge: "Runs on every scan",
    desc: "The one renewal that takes your website and your email down together. Read from your registry's own RDAP record.",
    checks: [
      "Registration expiry date — flagged 30 days out, and urgently inside 14",
      "Registrar transfer lock on generic TLDs (.com, .net, .org and similar)",
    ],
  },
  {
    id: "webapp",
    icon: "🧩",
    name: "Web Application Security",
    badge: "Runs on every scan",
    desc: "A grab-bag of checks that don't fit a single category but catch some of the most common real-world misconfigurations.",
    checks: [
      "robots.txt reviewed for sensitive disallowed paths it inadvertently advertises",
      "Dangerous HTTP methods enabled (PUT, DELETE, TRACE)",
      "Error pages that leak stack traces or framework internals",
      "CORS reflected-Origin misconfiguration (with or without credentials allowed)",
      "JavaScript library versions (jQuery, Moment.js, Lodash, Bootstrap, AngularJS…) matched against live CVE data from OSV.dev, including versions read from cdnjs, jsDelivr and unpkg URLs",
      "Cross-origin scripts and stylesheets loaded without a Subresource Integrity hash",
    ],
  },
  {
    id: "script-inventory",
    icon: "📜",
    name: "Third-Party Script Inventory",
    badge: "Runs on every scan",
    desc: "Every outside source your page loads JavaScript from — the inventory PCI DSS v4.0.1 requirement 6.4.3 asks for on payment pages, and the most common route for card-skimming code. Each source stays listed as unreviewed until you authorise it with a written justification.",
    checks: [
      "Scripts written into the page's HTML, plus those a tag manager or another script adds once the page runs in a real browser",
      "Whether each source's script tags carry a Subresource Integrity hash",
      "Payment pages recognised from evidence — card input fields, a checkout form, or a payment provider's script (Stripe, PayPal, Square and others) — and their scripts raised to medium",
      "New and removed script sources shown as changes between scans (PCI DSS 11.6.1). Changes inside a script's contents need a dedicated monitor",
    ],
  },
  {
    id: "end-of-life",
    icon: "⏳",
    name: "End-of-Life Software",
    badge: "Runs on every scan",
    desc: "Software whose maintainers have stopped publishing security fixes, so anything found in it from now on stays unfixed. Cyber Essentials requires it to be upgraded or removed. Dates come from endoflife.date.",
    checks: [
      "PHP, nginx and Apache versions your server reveals, checked against each release line's end-of-life date",
      "Drupal and Joomla core versions, and Angular, jQuery and Bootstrap on your pages",
      "A heads-up 90 days before a release line you run reaches end of life",
      "Versions installed from Ubuntu, Debian or Red Hat packages flagged for you to confirm with your vendor rather than reported as unpatched, since distributions keep backporting fixes",
    ],
  },
  {
    id: "cms",
    icon: "🧱",
    name: "CMS-Specific Deep Scans",
    badge: "Runs when detected",
    desc: "Once fingerprinting identifies WordPress, Joomla, or Drupal, a second pass runs checks specific to that platform.",
    checks: [
      "WordPress: XML-RPC exposure, REST API user enumeration, debug.log, readme.html version disclosure, wp-cron.php",
      "Joomla: core version disclosure via the administrator manifest, leftover installer files",
      "Drupal: core version disclosure via CHANGELOG.txt, update.php reachability, public JSON:API, uid 1 profile enumeration",
    ],
  },
  {
    id: "zap",
    icon: "⚡",
    name: activeTestingEnabled() ? "Active Application Scanning (OWASP ZAP)" : "Application Crawl (OWASP ZAP)",
    badge: "Scheduled scans",
    desc: activeTestingEnabled()
      ? "Crawls the site, then sends test attack input to its pages and forms to find weaknesses passive checks can't see. Part of the default scheduled scan, so it only runs on domains you've proved you control. To leave it out, choose the Safe or Exposure scan type for that site."
      : "Crawls the site and checks what its pages return for weaknesses, without sending attack input. Part of the default scheduled scan, so it only runs on domains you've proved you control.",
    checks: [activeTestingEnabled() ? "Spidering and active vulnerability scanning via a connected ZAP daemon" : "Crawl and passive checks with OWASP ZAP"],
  },
  {
    id: "sast",
    icon: "🧬",
    name: "Source Code Analysis (SAST)",
    badge: "Connected repository",
    desc: "If you connect your GitHub repository, scheduled scans read its source code with the open-source Opengrep engine and our own rule set for JavaScript/TypeScript, Python and PHP. Rules are tuned to report only clear patterns — request data flowing straight into a dangerous call — so expect few, specific findings with a file and line number. This is pattern matching, not a full code review: it can't see validation in another file or decide whether a route is reachable.",
    checks: [
      "Request input built into SQL queries (string concatenation or templates instead of bound parameters)",
      "Request input reaching eval / new Function / Node's vm module, or Python eval/exec, or PHP eval",
      "Request input reaching a shell: child_process exec or shell: true, subprocess shell=True, os.system, PHP system/exec",
      "Unsafe deserialisation of request data: pickle, PyYAML's unsafe loader, PHP unserialize, node-serialize",
      "PHP include/require of a path taken from the request",
      "Open redirects built from request parameters",
      "TLS certificate verification switched off (rejectUnauthorized: false, NODE_TLS_REJECT_UNAUTHORIZED=0, verify=False, CURLOPT_SSL_VERIFYPEER)",
      "Flask, Django and Laravel debug mode hard-coded on; JWTs decoded without signature verification or with the \"none\" algorithm",
      "Test folders, dependencies and build output are skipped, so deliberately vulnerable fixtures don't clutter your report",
    ],
  },
  {
    id: "authenticated",
    icon: "🔑",
    name: "Authenticated Scanning",
    badge: "Optional (Agency)",
    desc: "Give a monitored site a sign-in and scheduled scans check what's behind it. Log in once with a test account, or save a session cookie, a username and password, an access token or API key, or OAuth2 client credentials. We then crawl the pages it can reach, and read the endpoints in your API description, without changing anything. Signed-in results are kept apart from public ones. If the site refuses the sign-in or ends it part-way, the report says so instead of showing a clean result. It isn't deep access-control testing: we don't try to reach another user's records.",
    checks: [
      "Missing security headers, and weak CSP and CORS settings, on signed-in pages",
      "Session cookies missing Secure/HttpOnly/SameSite, which only show up once you're logged in",
      "API endpoints that return sensitive or undocumented fields to a signed-in caller",
      "Private API answers that a CDN or office proxy is allowed to keep and share",
    ],
  },
  {
    id: "dependencies",
    icon: "📦",
    name: "Open-Source Dependencies",
    badge: "Connected repository",
    desc: "Connect your GitHub repository and scheduled scans read its lockfile — the exact version of every package your project installs, including the ones your dependencies pull in — and check each against OSV.dev's vulnerability database. If OSV.dev can't be reached, the scan says so rather than reporting a clean result.",
    checks: [
      "Lockfiles: npm, pnpm and Yarn; Poetry and Pipenv; Composer; Go modules; Gradle; Bundler; Cargo; NuGet",
      "Transitive dependencies, with the chain that brings each one in (\"introduced via a > b > c\")",
      "Direct vs transitive and runtime vs development-only, where the lockfile records it",
      "The version that fixes every advisory found, when the advisory names one",
      "Projects without a lockfile: package.json, requirements.txt, composer.json, go.mod and pom.xml ranges, clearly marked as an approximation",
      "A CycloneDX 1.5 SBOM of every package (not just vulnerable ones) from the API",
    ],
  },
];

function CategoryCard({ category }: { category: CheckCategory }) {
  return (
    <div className="group relative rounded-lg border border-cyberborder bg-cyberpanel p-5 transition duration-200 hover:border-neon/50 hover:shadow-glowsm flex flex-col">
      <div className="mb-3 flex items-start gap-3">
        <span className="text-xl shrink-0 mt-0.5">{category.icon}</span>
        <div className="flex-1">
          <div className="flex items-start justify-between gap-2">
            <h3 className="font-mono text-sm font-semibold text-neon leading-snug">{category.name}</h3>
            {category.badge && (
              <span className="shrink-0 rounded-full bg-neon/10 px-2 py-0.5 text-xs font-medium text-neon border border-neon/20">
                {category.badge}
              </span>
            )}
          </div>
          <p className="mt-1.5 text-sm text-cybertext/70 leading-relaxed">{category.desc}</p>
        </div>
      </div>

      <ul className="mt-3 space-y-1.5 flex-1">
        {category.checks.map((item) => (
          <li key={item} className="flex items-start gap-2 text-xs text-cybertext/60">
            <span className="shrink-0 mt-0.5 text-neon/50">›</span>
            <span>{item}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

export default function WhatWeCheckPage() {
  return (
    <div className="bg-cyberbg min-h-screen text-cybertext">
      {/* Hero */}
      <div className="relative overflow-hidden border-b border-cyberborder px-6 py-20 text-center">
        <div className="bg-grid pointer-events-none absolute inset-0 opacity-40" />
        <div className="relative">
          <p className="mb-3 font-mono text-sm text-neon" aria-hidden="true">
            <span className="text-cybertext/60">$</span> cat ./scanner/checks.log
          </p>
          <h1 className="mx-auto max-w-2xl text-4xl font-bold sm:text-5xl">What we check</h1>
          <p className="mx-auto mt-4 max-w-2xl text-cybertext/70">
            Every check listed here runs automatically as part of a Security Score scan. Nothing is
            hidden behind &ldquo;proprietary methodology&rdquo; — this is the actual list, kept in sync
            with the scanner code. See also{" "}
            <Link href="/how-scoring-works" className="text-neon underline hover:no-underline">
              how scoring works
            </Link>{" "}
            and{" "}
            <Link href="/scan-traffic" className="text-neon underline hover:no-underline">
              what our scans send
            </Link>
            .
          </p>
          <div className="mt-8 flex flex-wrap justify-center gap-3">
            <Link
              href="/signup"
              className="rounded-md bg-neon px-6 py-2.5 text-sm font-semibold text-cyberbg shadow-glow hover:opacity-90"
            >
              Run a free scan
            </Link>
            <Link
              href="/services"
              className="rounded-md border border-cybertext/20 px-6 py-2.5 text-sm font-semibold text-cybertext hover:border-neon hover:text-neon"
            >
              View services
            </Link>
          </div>
        </div>
      </div>

      {/* Categories */}
      <div className="mx-auto max-w-5xl px-6 py-16">
        <div className="mb-8">
          <p className="mb-1 font-mono text-xs text-neon/60">// scan categories</p>
          <p className="text-sm text-cybertext/50">
            A scan you start from the dashboard is read-only: at most it sends a few harmless test
            requests, never an attack payload.{" "}
            {activeTestingEnabled()
              ? "Scheduled scans go further: by default they include active testing, which sends test attack input to your site, so they only run on a domain you've proved you control. You can choose a scan type without active testing for any site."
              : "Scheduled scans go further, with open port, software version and TLS checks and a wider crawl, so they only run on a domain you've proved you control. They don't send attack input either, so they can't find every flaw that only shows up when it is attacked, such as many SQL injection flaws."}
          </p>
        </div>

        <h2 className="sr-only">Check categories</h2>
        <div className="grid gap-4 sm:grid-cols-2">
          {categories.map((c) => (
            <CategoryCard key={c.id} category={c} />
          ))}
        </div>

        {/* How results are scored and explained */}
        <div className="mt-16">
          <div className="mb-5 flex items-center gap-3" aria-hidden="true">
            <span className="font-mono text-xs text-neon/60">// after the scan</span>
            <div className="h-px flex-1 bg-cyberborder" />
          </div>
          <h2 className="mb-1 text-xl font-bold text-cybertext">How every finding is scored and explained</h2>
          <p className="mb-6 text-sm text-cybertext/50">
            Running the checks is half the product — turning results into something you can act on is
            the other half.
          </p>
          <div className="grid gap-4 sm:grid-cols-2">
            <CategoryCard
              category={{
                id: "scoring",
                icon: "📊",
                name: "Severity scoring",
                desc: "Every finding is rated critical, high, medium, low, or info, and rolled up into a single score out of 100 so you can track improvement over time.",
                checks: [
                  "Critical/high/medium/low/info severity on every finding",
                  "0–100 score with weighted penalties per severity, raised for known-exploited (CISA KEV) and high-EPSS vulnerabilities and floored at the finding's CVSS band",
                  "Score trend chart across every past scan of the same target",
                ],
              }}
            />
            <CategoryCard
              category={{
                id: "cve",
                icon: "🧬",
                name: "Live CVE references",
                desc: "Where a finding is a known-vulnerable JS library, we look up real CVE IDs from OSV.dev at scan time rather than relying on a hardcoded list that goes stale.",
                checks: [
                  "Live OSV.dev lookup for vulnerable JS libraries",
                  "Checks both direct advisory IDs and GHSA aliases",
                  "Falls back gracefully — no CVE claimed if OSV.dev is unreachable",
                ],
              }}
            />
            <CategoryCard
              category={{
                id: "exploited",
                icon: "🎯",
                name: "Known-exploited flags",
                desc: "Severity says how bad a flaw could be; this says whether attackers are using it. Every CVE we report is checked against CISA's Known Exploited Vulnerabilities catalog and scored with FIRST's EPSS model, and your report sorts the exploited ones first.",
                checks: [
                  "\"Actively exploited\" when a CVE is in CISA's KEV catalog, with ransomware use called out",
                  "EPSS: the probability of exploitation activity in the next 30 days",
                  "Never guessed — if either source is unreachable, the flag is left off rather than shown as safe",
                ],
              }}
            />
            <CategoryCard
              category={{
                id: "emerging-threats",
                icon: "🚨",
                name: "Emerging-threat alerts",
                desc: "When CISA adds a vulnerability to its Known Exploited Vulnerabilities catalog, we check it against the software and versions your latest scan of each site found, every 6 hours, and alert you without waiting for your next scan. Paid plans: email, plus Slack or Teams on Pro and Agency.",
                checks: [
                  "Affected versions from NVD's records, and from the GitHub advisory for JavaScript libraries",
                  "\"Affected\" only when the version we saw is inside the vulnerable range",
                  "\"Check your version\" when we saw the product but not its exact version, or it came from a Linux distribution that may have patched it",
                  "Never alerted on a product name alone, and a lookup that fails is retried rather than treated as safe",
                ],
              }}
            />
            <CategoryCard
              category={{
                id: "attack-surface-changes",
                icon: "🛰️",
                name: "New hostname and DNS change alerts",
                desc: "After each scan we tell you about hostnames under your domain whose first certificate in public Certificate Transparency logs was issued since your previous scan, and about changes to your name servers, mail servers, SPF and DMARC records. A subdomain nobody recognises can be a forgotten service or someone else using your domain; a changed name or mail server you didn't make can mean the domain was taken over. Paid plans: email, plus Slack or Teams on Pro and Agency.",
                checks: [
                  "A hostname counts as new only when the certificate logs show it is: one our sources simply hadn't listed before is not",
                  "Each new hostname and each DNS change is reported once, even when you monitor both www and the bare domain",
                  "DNS records are compared with what we saw before, and a lookup that fails is never reported as a removed record",
                ],
              }}
            />
            <CategoryCard
              category={{
                id: "remediation",
                icon: "🛠️",
                name: "Copy-pasteable remediation",
                desc: "Every finding type ships with specific fix instructions — config snippets for nginx, Apache, Next.js, and Azure Static Web Apps where relevant, not generic advice.",
                checks: [
                  "Per-finding Markdown remediation with real config snippets",
                  "Automated PRs available — findings become an actual pull request with a SECURITY-FIXES.md",
                  "AI-tailored guidance available on request for your specific detected stack",
                ],
              }}
            />
            <CategoryCard
              category={{
                id: "diffing",
                icon: "🔁",
                name: "Scan-to-scan comparison",
                desc: "Every finding carries a stable identity, so re-scanning the same target shows exactly what's new and what's been fixed — not just a fresh, unrelated list.",
                checks: [
                  "New vs. fixed vs. unchanged, compared against your last scan",
                  "Shareable, read-only report links for clients or auditors",
                  "Exportable PDF reports",
                ],
              }}
            />
          </div>
        </div>

        {/* How we avoid false positives */}
        <div id="methodology" className="mt-16 scroll-mt-24">
          <div className="mb-5 flex items-center gap-3" aria-hidden="true">
            <span className="font-mono text-xs text-neon/60">// methodology</span>
            <div className="h-px flex-1 bg-cyberborder" />
          </div>
          <h2 className="mb-1 text-xl font-bold text-cybertext">How we avoid false positives</h2>
          <p className="mb-6 text-sm text-cybertext/50">
            The single biggest failure mode for this kind of scanning is a catch-all site that
            returns 200 for every URL — naively probed, that looks like every sensitive file and
            every admin panel exists. Here&apos;s specifically what stops that.
          </p>
          <div className="grid gap-4 sm:grid-cols-2">
            <CategoryCard
              category={{
                id: "baseline",
                icon: "🧪",
                name: "Known-404 baseline first",
                desc: "Before probing anything real, every path-probing check fingerprints the site root and a random, guaranteed-nonexistent URL. If that random URL returns 200, the site serves a catch-all — and every subsequent probe gets compared against that baseline, not treated as a finding on its own.",
                checks: [
                  "Shared across every path-probing check (src/lib/scanners/httpProbe.ts) — one proven implementation, not a copy per scanner",
                  "ETag / Content-Length compared against the site root as a first, cheap signal",
                ],
              }}
            />
            <CategoryCard
              category={{
                id: "masking",
                icon: "🎭",
                name: "Path-masked body comparison",
                desc: "Catch-all shells often echo the requested URL back into the page (a router, a canonical link, an error message) — which would otherwise make every probed path look like a different document, and can accidentally satisfy a content check by pure coincidence. The probed path is masked out of both bodies before they're ever compared.",
                checks: [
                  "Prefix/suffix similarity match on the masked bodies — ≥85% shared content counts as \"the same page\"",
                  "Applied identically whether the probe is for a leaked .env file or an open directory listing",
                ],
              }}
            />
            <CategoryCard
              category={{
                id: "assertions",
                icon: "✅",
                name: "Content assertions, not just status codes",
                desc: "A 200 response alone is never enough to call something exposed. Each check asserts the body actually looks like what it claims to have found.",
                checks: [
                  "A .env \"hit\" must match a real KEY=value assignment pattern, not just any 200",
                  "A directory listing must show both an \"Index of /...\" title and a Parent Directory link — a page that merely loads at /uploads/ (an upload form, say) doesn't count",
                  "A .htpasswd \"hit\" must match a real password-hash line format",
                ],
              }}
            />
            <CategoryCard
              category={{
                id: "scoped",
                icon: "🎯",
                name: "Scoped to evidence we actually have",
                desc: "Every check only reports what it can back up — no guessing at what \"might\" be there.",
                checks: [
                  "Cloud misconfig only tests buckets the target's own page source references — never guesses bucket names against infrastructure the customer doesn't own",
                  "CVE references come from a live OSV.dev lookup against the exact detected version — no CVE claimed if the lookup fails or nothing matches",
                  "CMS deep scans (WordPress/Joomla/Drupal) only run once fingerprinting has actually detected that CMS",
                ],
              }}
            />
          </div>
        </div>

        {/* What this can't detect */}
        <div className="mt-16">
          <div className="mb-5 flex items-center gap-3" aria-hidden="true">
            <span className="font-mono text-xs text-neon/60">// limits</span>
            <div className="h-px flex-1 bg-cyberborder" />
          </div>
          <h2 className="mb-1 text-xl font-bold text-cybertext">What this can&apos;t detect</h2>
          <p className="mb-6 text-sm text-cybertext/50">
            Automated scanning is genuinely good at what&apos;s listed above, and genuinely bad at
            everything below. Worth knowing before you treat a clean scan as a clean bill of health.
          </p>
          <div className="rounded-xl border border-cyberborder bg-cyberpanel p-6">
            <ul className="space-y-3 text-sm text-cybertext/70">
              <li className="flex gap-3">
                <span className="shrink-0 text-amber-400">▸</span>
                <span>
                  <strong className="text-cybertext">Business logic flaws</strong> — price manipulation,
                  privilege escalation through a legitimate workflow, coupon/quantity abuse. These
                  require understanding what the application is <em>supposed</em> to do, which no
                  automated scan can infer.
                </span>
              </li>
              <li className="flex gap-3">
                <span className="shrink-0 text-amber-400">▸</span>
                <span>
                  <strong className="text-cybertext">Deep authenticated testing</strong> — a scan
                  sees your public site unless you give it a sign-in (Agency plan). With one, it crawls the
                  pages and reads the documented API endpoints that sign-in can reach. It doesn&apos;t test
                  whether one logged-in user can reach another user&apos;s data (classic IDOR), and it
                  can&apos;t get past a text message, push or security key step, or a &ldquo;sign in with&rdquo;
                  button.
                </span>
              </li>
              <li className="flex gap-3">
                <span className="shrink-0 text-amber-400">▸</span>
                <span>
                  <strong className="text-cybertext">Zero-days and unknown vulnerabilities</strong> —
                  nuclei and the fingerprinting checks match against known template/CVE databases.
                  Anything not yet publicly known or catalogued won&apos;t be flagged.
                </span>
              </li>
              <li className="flex gap-3">
                <span className="shrink-0 text-amber-400">▸</span>
                <span>
                  <strong className="text-cybertext">DKIM on a custom selector</strong> — a DKIM key
                  lives at a selector name chosen freely by whoever set it up, and it cannot be
                  discovered from DNS. We probe the defaults the major providers use, so finding a key
                  is real evidence, but not finding one isn&apos;t proof of absence. We report that
                  case as informational, never as &ldquo;DKIM missing&rdquo;.
                </span>
              </li>
              <li className="flex gap-3">
                <span className="shrink-0 text-amber-400">▸</span>
                <span>
                  {activeTestingEnabled() ? (
                    <>
                      <strong className="text-cybertext">Real active scanning, most of the time</strong> —
                      nmap/nuclei/a real ZAP active scan only run on the scheduled monitoring path,
                      where domain ownership has already been verified. An on-demand dashboard scan is
                      passive/read-only checks only.
                    </>
                  ) : (
                    <>
                      <strong className="text-cybertext">Flaws that only show up under attack</strong> —
                      we don&apos;t send attack input to your forms and pages, so we can miss injection
                      and access-control flaws that need it.
                    </>
                  )}
                </span>
              </li>
              <li className="flex gap-3">
                <span className="shrink-0 text-amber-400">▸</span>
                <span>
                  <strong className="text-cybertext">Physical, social, and process risk</strong> — phishing
                  susceptibility, insider threats, physical access controls, offline backup hygiene. None
                  of that is visible from the outside of a website.
                </span>
              </li>
            </ul>
            <p className="mt-5 text-xs text-cybertext/50">
              Finding most of these takes a person, not a scanner: a penetration tester for the technical
              ones, and your own policies and training for the rest.
            </p>
          </div>
        </div>

        {/* Third-party tools. The Nmap notice is required by the Nmap Public Source
            License §6 for a hosted service that runs Nmap scans (SCANNER-INVENTORY.md). */}
        <div className="mt-16" id="open-source-tools">
          <h2 className="mb-1 text-xl font-bold text-cybertext">Open-source tools we run</h2>
          <div className="mt-4 rounded-xl border border-cyberborder bg-cyberpanel p-6 text-sm text-cybertext/70">
            <p>
              <strong className="text-cybertext">This service uses the Nmap Security Scanner</strong> to
              perform its network service detection.{" "}
              <a href="https://nmap.org/" className="text-neon underline hover:text-cybertext" rel="noopener noreferrer">
                https://nmap.org/
              </a>
            </p>
            <p className="mt-3">
              Scheduled scans also run other open-source tools, including nuclei, OWASP ZAP, testssl.sh,
              Trivy, Gitleaks and Opengrep, each unmodified, as a separate program under its own licence.
            </p>
          </div>
        </div>

        {/* CTA */}
        <div className="mt-16 rounded-xl border border-neon/30 bg-cyberpanel p-8 text-center">
          <p className="mb-1 font-mono text-xs text-neon/60">// ready?</p>
          <h2 className="mb-2 text-2xl font-bold">See it run against your own site</h2>
          <p className="mb-6 text-cybertext/70">
            Free automated scan, usually ready within minutes of proving you own the site. No commitment.
          </p>
          <Link
            href="/signup"
            className="inline-block rounded-md bg-neon px-6 py-2.5 text-sm font-semibold text-cyberbg shadow-glow hover:opacity-90"
          >
            Run a free scan
          </Link>
        </div>
      </div>
    </div>
  );
}
