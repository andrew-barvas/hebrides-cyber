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
            Not every request names us. Some checks use other open-source tools, which send their own name or a browser&apos;s. Anyone can also copy our name, so it isn&apos;t proof that a request came from us.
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
          <p>Scheduled scans also run other tools that read more pages, so expect more requests from them than the crawler&apos;s alone.</p>

          <h2>What it doesn&apos;t send</h2>
          {activeTestingEnabled() ? (
            <p>A scan you start from the dashboard never sends attack input. Scheduled scans can, but only to a domain whose owner has proved they control it.</p>
          ) : (
            <p>We don&apos;t send attack input to your forms and pages, guess passwords, or try to overload a site. Scheduled scans only run on a domain whose owner has proved they control it.</p>
          )}

          <h2>How to slow or stop it</h2>
          <ul>
            <li>
              <strong>It&apos;s your site and your account:</strong> set the hours we may scan in, or remove the site, on <Link href="/dashboard/assets">your assets page</Link>.
            </li>
            <li>
              <strong>robots.txt:</strong> our crawler follows it. To keep it to your front page, add the lines below. The other tools in a scheduled scan don&apos;t all follow robots.txt.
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
