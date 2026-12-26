// What our scans look like from the other end, for whoever runs the site or
// reads its logs. Names and crawl limits come from the code that uses them; the
// port figures are held to it by page.test.tsx.
import type { Metadata } from "next";
import Link from "next/link";
import ScanSourceIps from "@/components/ScanSourceIps";
import { activeTestingEnabled } from "@/lib/activeTesting";
import { CRAWL_LIMITS, CRAWLER_AGENT_TOKEN, CRAWLER_USER_AGENT } from "@/lib/scanners/crawler";

export const metadata: Metadata = {
  title: "What Our Scans Send — Hebrides Cyber",
  description: "Seen Hebrides Cyber in your logs? What our scans send, how much, what they never send, and how to slow or stop them.",
  alternates: { canonical: "/scan-traffic" },
};

export default function ScanTrafficPage() {
  return (
    <div className="min-h-screen bg-cyberbg px-6 py-16 text-cybertext">
      <div className="mx-auto max-w-3xl">
        <h1 className="text-4xl font-bold">What our scans send</h1>
        <p className="mt-4 text-cybertext/80">If you&apos;ve seen us in your logs, or you&apos;re about to have your site scanned, this is what to expect.</p>
        <div className="prose prose-slate mt-8 max-w-none dark:prose-invert dark:prose-headings:text-neon dark:prose-a:text-neon dark:prose-strong:text-cybertext">
          <h2>How to recognise us</h2>
          <p>Our crawler names itself on every page it asks for:</p>
          <p>
            <code className="break-all">{CRAWLER_USER_AGENT}</code>
          </p>
          <p>
            Our free instant check calls itself <code className="break-all">HebridesCyberInstantCheck/1.0</code>. It reads a site&apos;s front page when someone types its address into <Link href="/check">the check</Link>.
          </p>
          <p>
            Not every request names us. Many of our own checks arrive as plain <code>node</code>, and the open-source tools in a scheduled scan send their own name or a browser&apos;s. Anyone can also copy our name, so it isn&apos;t proof that a request came from us.
          </p>

          <ScanSourceIps />

          <h2>What a scan sends</h2>
          <ul>
            <li>
              <strong>Page requests.</strong> Our crawler reads up to {CRAWL_LIMITS.maxPages} pages, {CRAWL_LIMITS.concurrency} at a time, and stops after {CRAWL_LIMITS.budgetMs / 1000} seconds.
            </li>
            <li>
              <strong>Connections to ports.</strong> A scan you start from the dashboard tries the 30 ports that matter most. A scheduled scan can try the 1,000 most common ones, and asks the open ones what software they run.
            </li>
            <li>
              <strong>TLS connections</strong>, to see which versions and certificates your server accepts.
            </li>
            <li>
              <strong>Requests for files that shouldn&apos;t be public</strong>, such as backups and settings files. These often show up in logs as &ldquo;not found&rdquo;.
            </li>
          </ul>
          <p>Scheduled scans also run other tools that read more pages, so expect more requests from them than the crawler&apos;s alone. They also check SSH settings, and ask your DNS servers whether they give out their full list of names.</p>

          <h2>What can look like an attack</h2>
          <p>Some checks only work by asking a question an attacker might ask. They can set off a firewall or show up in a log:</p>
          <ul>
            <li>
              <strong>A few test logins.</strong> We send the made-up login <code>test</code> / <code>test</code> up to five times in a row to common login addresses, and once to an address that doesn&apos;t exist, to see whether your site limits repeated tries.
            </li>
            <li>
              <strong>A made-up web address.</strong> We add <code>evil.example.com</code>, which belongs to nobody, to a few requests, to see whether your site would send visitors there or trust it.
            </li>
            <li>
              <strong>GraphQL questions</strong> to common addresses, to see whether an API describes itself to strangers.
            </li>
          </ul>

          <h2>What we don&apos;t do</h2>
          <p>We don&apos;t work through lists of passwords, use anyone&apos;s real login to get in, or try to overload a site.</p>
          {activeTestingEnabled() ? (
            <p>Scheduled scans can include active testing, which sends test attack input. For customers, they only run on a domain they&apos;ve proved they control.</p>
          ) : (
            <p>We don&apos;t run active testing, which sends attack input such as SQL injection to forms and pages. For customers, scheduled scans only run on a domain they&apos;ve proved they control.</p>
          )}

          <h2>How to slow or stop it</h2>
          <ul>
            <li>
              <strong>It&apos;s your site and your account:</strong> set the hours scheduled scans may start in, or remove the site, on <Link href="/dashboard/assets">your assets page</Link>.
            </li>
            <li>
              <strong>robots.txt:</strong> our crawler follows it. To keep it to your front page, add the lines below. They don&apos;t stop the rest of a scan: our other checks don&apos;t read robots.txt, and one tool in scheduled scans that ignores it uses the crawler&apos;s name too.
              <pre>
                <code>{`User-agent: ${CRAWLER_AGENT_TOKEN}\nDisallow: /`}</code>
              </pre>
            </li>
            <li>
              <strong>Someone else is having your site scanned, or a scan is causing trouble:</strong> <Link href="/contact">tell us</Link>. Give the site&apos;s address and the time of a request, and we&apos;ll look into it.
            </li>
          </ul>
          <p>
            For what the results cover, see <Link href="/what-we-check">what we check</Link>.
          </p>
        </div>
      </div>
    </div>
  );
}
