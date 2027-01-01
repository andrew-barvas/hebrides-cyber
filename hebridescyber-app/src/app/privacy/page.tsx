import type { Metadata } from "next";
import Link from "next/link";
import { MAX_LOOKOUT_CONTACTS } from "@/lib/lookoutContacts";

export const metadata: Metadata = {
  title: "Privacy Policy — Hebrides Cyber",
  description: "How Hebrides Cyber collects, uses, and protects your personal data.",
  alternates: { canonical: "/privacy" },
};

const LAST_UPDATED = "January 2027";
const CONTACT_EMAIL = "admin@hebridescyber.co.uk";
const COMPANY = "Hebrides Cyber";
const COMPANY_LOCATION = "Scotland, UK";

export default function PrivacyPage() {
  return (
    <div className="bg-slatelight dark:bg-cyberbg min-h-screen">
      <div className="bg-grid pointer-events-none fixed inset-0 opacity-0 dark:opacity-20" />

      <div className="relative mx-auto max-w-3xl px-6 py-16">
        <Link
          href="/"
          className="mb-8 inline-block font-mono text-xs text-slatedark/80 hover:text-atlantic dark:text-cybermuted dark:hover:text-neon transition-colors"
        >
          ← Back to home
        </Link>

        <div className="mb-10">
          <p className="font-mono text-xs text-neon mb-2" aria-hidden="true">// privacy-policy.md</p>
          <h1 className="text-3xl font-bold text-slatedark dark:text-cybertext">Privacy Policy</h1>
          <p className="mt-2 text-sm text-slatedark/80 dark:text-cybermuted">Last updated: {LAST_UPDATED}</p>
        </div>

        <div className="prose prose-slate max-w-none dark:prose-invert dark:prose-headings:text-neon dark:prose-a:text-neon dark:prose-strong:text-cybertext dark:prose-code:text-neon dark:prose-code:bg-cyberpanel">
          <h2>1. Who we are</h2>
          <p>
            {COMPANY} (&ldquo;we&rdquo;, &ldquo;us&rdquo;, &ldquo;our&rdquo;) provides automated security scanning,
            penetration testing advisory, and CI/CD hardening services. We are based in the {COMPANY_LOCATION}.
            For data protection purposes we act as the <strong>data controller</strong> of the personal data
            we collect via this website.
          </p>
          <p>
            Questions about this policy: <a href={`mailto:${CONTACT_EMAIL}`}>{CONTACT_EMAIL}</a>
          </p>

          <h2>2. What data we collect</h2>
          <h3>2a. Account data</h3>
          <p>When you sign up or sign in we collect:</p>
          <ul>
            <li>Email address (used for authentication and service communications)</li>
            <li>Full name and company name (optional, entered in your profile)</li>
            <li>Authentication metadata (sign-in timestamps, MFA enrolment) managed by Supabase Auth</li>
            <li>The browser and kind of device each sign-in uses, so you can recognise it in your list of signed-in devices. Each week we also count how many people used a phone, and keep only the totals</li>
            <li>For each sign-in, a scrambled code for the browser it came from, so we can email you about one we don&apos;t recognise. The code can&apos;t identify you or your device to anyone else</li>
            <li>The names and logos of your clients, if you use the client list, and which of your sites are theirs. A logo is stored at a long, random web address that anyone who has it can open, so that report emails can show it. Deleting a client deletes its name and logo from the list, and any report scheduled for them</li>
            <li>The email addresses you ask us to send scheduled reports to</li>
            <li>Comments you write and files you attach to a finding, and who added them. Files are stored encrypted, and are shown only to your account and its team</li>
          </ul>
          <p>
            If you join someone&apos;s team, its owner can see your email address, your role, whether you use
            two-factor sign-in and the day you last used Hebrides Cyber. When they review who has access, those
            details are kept in their activity log for 12 months.
          </p>

          <h3>2b. Scan data</h3>
          <p>
            When you run a security scan we record the target URL, scan results (TLS grade, header findings,
            DNS records, exposed paths, vulnerability findings, how quickly the page loaded, what it loaded from
            other sites, accessibility problems), a computed score, and an AI-generated summary.
            <strong> Scan targets must be domains you own or are authorised to test</strong> — by submitting
            a scan you confirm this.
          </p>

          <h3>2c. Contact enquiries</h3>
          <p>
            If you use the contact form we store your name, email address, website URL (if provided), and
            your message. We use this to respond to your enquiry.
          </p>

          <h3>2d. Subscription and billing</h3>
          <p>
            Subscription status and plan tier are stored in our database. Payment card details are
            handled entirely by <a href="https://stripe.com/gb/privacy" target="_blank" rel="noreferrer">Stripe</a>;
            we never see or store full card numbers.
          </p>

          <h3>2e. Usage analytics</h3>
          <p>
            We use Google Analytics 4 to understand how the site is used (page views, session duration).
            Analytics cookies are only set after you accept the cookie consent banner. You can opt out
            at any time by withdrawing consent (click &ldquo;Cookie settings&rdquo; in the site footer).
          </p>

          <h3>2f. Server logs</h3>
          <p>
            Our hosting provider (Microsoft Azure) retains standard server access logs (IP address, request
            path, timestamp, HTTP status) for up to 30 days for security and operational purposes.
          </p>

          <h3>2g. Error monitoring</h3>
          <p>
            We use <a href="https://sentry.io/privacy/" target="_blank" rel="noreferrer">Sentry</a> to
            receive a report when something goes wrong on the site or in our background scan jobs, so we can
            find and fix faults. A report contains technical details of the fault: the error message and
            stack trace, the page address, your browser and device type, and the request that triggered it.
            Values that look like credentials (passwords, tokens, API keys) are redacted before a report is
            sent. Error reports are used only to maintain the service, not for analytics or advertising.
          </p>

          <h3>2h. Activity and delivery logs</h3>
          <p>
            We keep an audit log of security-relevant actions on your account, such as creating an API key,
            inviting a team member or adding a webhook. Each entry records what was done, when, the item
            affected and, where a person did it, their user ID and email address. It can also include details
            of the action, such as the email address of someone you invite.
          </p>
          <p>
            If you set up webhooks for Threat Watch, failed scans or new findings, we keep a log of each event
            we send for 30 days: its content (which can include the address of the affected website, the name of
            a device and the titles of findings), the delivery status, your server&apos;s
            response code, any error and the timing.
          </p>

          <h3>2i. Microsoft 365 connection</h3>
          <p>
            Connecting Microsoft 365 is optional. An administrator in your organisation gives our application
            read-only access on Microsoft&apos;s own consent page, then signs in so we can confirm they are an
            administrator. We store your organisation&apos;s Microsoft tenant ID and when it was connected.
            We never see their password, and we do not store the access tokens Microsoft gives us.
          </p>
          <p>
            During a scan we read security settings from Microsoft: sign-in, password and guest access
            policies, who holds the Global Administrator role, your domains, and whether sign-in logs are
            available. For each active user account we also read the user name and the inbox rules, to find
            rules that forward email outside your organisation. We do not read emails, files, calendars or
            chats.
          </p>
          <p>
            The results are saved with the scan. They can include the user names of Global Administrators and
            of people whose mailboxes forward email outside your organisation, and the addresses it is
            forwarded to. You can disconnect at any time on the Integrations page, and we then stop reading
            your settings. To withdraw the permission itself, an administrator deletes the Hebrides Cyber
            application in the Microsoft Entra admin center.
          </p>

          <h3>2j. Threat emails without an account</h3>
          <p>
            If you ask on our threats page to follow a vendor, product or search, we store your email address, what
            you follow and which entries we have already sent you. We email you one link to confirm, and nothing more
            unless you use it. Every email has a link to stop, and stopping deletes your address from this list.
          </p>

          <h3>2k. People we contact about Lookout</h3>
          <p>
            If your organisation uses our Lookout service, the person who holds its account can list up to{" "}
            {MAX_LOOKOUT_CONTACTS} people for us to contact. For each one we store a name, an email address or phone
            number (or both), a role if they give one, whether to email them when a report is ready, and the order to
            ring them in if something is urgent. We use these details for nothing else. The account holder and our own
            staff can see the list. Being on it doesn&apos;t let anyone into the account, and the email about a report
            says only that it is ready.
          </p>
          <p>
            If you are on such a list, your details came from the person who holds your organisation&apos;s account.
            To correct them or be taken off the list, ask that person, or email us.
          </p>

          <h2>3. Why we process your data (legal basis)</h2>
          <div className="overflow-x-auto">
          <table>
            <thead>
              <tr><th>Data</th><th>Purpose</th><th>Lawful basis</th></tr>
            </thead>
            <tbody>
              <tr><td>Account &amp; authentication</td><td>Providing the service</td><td>Contract</td></tr>
              <tr><td>Scan data</td><td>Delivering scan results and reports</td><td>Contract</td></tr>
              <tr><td>Microsoft 365 settings and user names</td><td>Checking your organisation&apos;s accounts for security weaknesses</td><td>Contract; legitimate interests for your staff&apos;s accounts</td></tr>
              <tr><td>Contact enquiries</td><td>Responding to your enquiry</td><td>Legitimate interests</td></tr>
              <tr><td>Threat emails without an account</td><td>Sending the emails you asked for</td><td>Consent</td></tr>
              <tr><td>People we contact about Lookout</td><td>Telling them a report is ready, and ringing them about something urgent</td><td>Legitimate interests</td></tr>
              <tr><td>Billing</td><td>Processing subscription payments</td><td>Contract</td></tr>
              <tr><td>Analytics</td><td>Improving the site</td><td>Consent</td></tr>
              <tr><td>Server logs</td><td>Security and operations</td><td>Legitimate interests</td></tr>
              <tr><td>Error reports</td><td>Finding and fixing faults</td><td>Legitimate interests</td></tr>
              <tr><td>Audit log</td><td>Security and accountability</td><td>Legitimate interests</td></tr>
              <tr><td>Websites that have had a free trial</td><td>Giving each website one free trial</td><td>Legitimate interests</td></tr>
              <tr><td>Webhook delivery logs</td><td>Delivering events and fixing failed deliveries</td><td>Contract</td></tr>
            </tbody>
          </table>
          </div>

          <h2>4. Who we share data with</h2>
          <p>We do not sell personal data. We share data with the following service providers:</p>
          <ul>
            <li><strong>Supabase</strong> — database and authentication (hosted in EU region)</li>
            <li><strong>Stripe</strong> — payment processing</li>
            <li><strong>Microsoft Azure</strong> — hosting, compute, and blob storage</li>
            <li><strong>Google Analytics</strong> — usage analytics (only with your consent)</li>
            <li><strong>Sentry</strong> — error monitoring (technical error reports from the site and our scan jobs)</li>
            <li><strong>Resend</strong> — transactional email (contact form notifications, messages about your account, telling Lookout contacts that a report is ready, and the threat emails you ask for)</li>
          </ul>
          <p>All processors are bound by data processing agreements and process data only on our instructions.</p>

          <h3>Alerts on your devices</h3>
          <p>
            If you turn on alerts for a phone or computer, they reach it through the maker of its browser:{" "}
            <strong>Apple</strong>, <strong>Google</strong>, <strong>Microsoft</strong> or <strong>Mozilla</strong>. We keep the
            address your browser gives us until you turn alerts off, or until we next send one after that device has signed out.
            Each message is encrypted, so they can&apos;t read it, and it never says which site or problem it is about.
          </p>

          <h3>Systems you connect</h3>
          <p>
            If you connect your own monitoring system, we send it the events you choose. If you include your activity log,
            that contains the user IDs and email addresses of people on your account, what they did and when. What happens
            to it there is up to you.
          </p>

          <h3>Website lookups</h3>
          <p>
            When we scan a website, some checks look it up with outside services that hold public security
            and internet records. Depending on the scan, we send:
          </p>
          <ul>
            <li>the web address to <strong>Google Safe Browsing</strong>, to see if it is listed for malware or phishing</li>
            <li>the site&apos;s IP address to <strong>Shodan</strong>, to see which services and known weaknesses are publicly recorded for it</li>
            <li>
              the domain name to <strong>Cloudflare</strong> (to find its IP address), <strong>crt.sh</strong> and
              similar public certificate and DNS databases (to find its subdomains), the{" "}
              <strong>Internet Archive</strong> (to find old pages) and the domain&apos;s own <strong>registry</strong>{" "}
              (to check its registration)
            </li>
          </ul>
          <p>
            Some deeper scans also test whether your site can be made to contact an outside server. By default
            that server is run by <strong>ProjectDiscovery</strong>, which can then see that your site contacted it.
          </p>
          <p>
            We do not send them your name, your account details or your scan results. Like the services below, they
            answer our lookups and are not processors working on our instructions.
          </p>

          <h3>Software package lookups</h3>
          <p>
            If you connect a code repository, or we find JavaScript libraries on your website, we check the
            software packages you use against public databases to find known vulnerabilities, licence details
            and suspicious packages. To do this we send the names and version numbers of those packages,
            including any private packages listed in your repository, to{" "}
            <a href="https://osv.dev" target="_blank" rel="noreferrer">OSV.dev</a> and{" "}
            <a href="https://deps.dev" target="_blank" rel="noreferrer">deps.dev</a> (both run by Google), and
            some of the names to the public package registries{" "}
            <a href="https://www.npmjs.com" target="_blank" rel="noreferrer">npm</a> and{" "}
            <a href="https://pypi.org" target="_blank" rel="noreferrer">PyPI</a>. We do not send them your source
            code, your account details or the name of your repository. These are public services that answer
            our lookups, not processors working on our instructions. If you don&apos;t want this check to run
            on your code, don&apos;t connect a repository.
          </p>

          <h2>5. International transfers</h2>
          <p>
            Some of our processors operate outside the UK/EEA. Where data is transferred internationally
            we rely on standard contractual clauses or adequacy decisions in place between the UK and
            the relevant countries to ensure equivalent protection.
          </p>

          <h2>6. How long we keep data</h2>
          <ul>
            <li><strong>Account data:</strong> for as long as your account is active, then deleted within 30 days of account closure.</li>
            <li><strong>Scan results:</strong> retained for 12 months then purged automatically.</li>
            <li><strong>Comments and files on findings:</strong> until they are deleted, or your account is erased.</li>
            <li><strong>Microsoft 365 connection:</strong> the tenant ID, until you disconnect or your account is erased. Results are kept as part of the scan.</li>
            <li><strong>Contact enquiries:</strong> retained for 12 months, then deleted.</li>
            <li><strong>Threat emails without an account:</strong> until you stop them. A request you don&apos;t confirm is deleted after 7 days.</li>
            <li><strong>People we contact about Lookout:</strong> until the account holder removes them, or the account is erased.</li>
            <li><strong>PDF reports</strong> stored in Azure Blob Storage: deleted after 90 days.</li>
            <li><strong>Server logs:</strong> up to 30 days.</li>
            <li><strong>Audit log:</strong> retained for 12 months, then deleted. If we erase your account sooner, we remove your user ID and email address from it.</li>
            <li><strong>Browsers you sign in from:</strong> the scrambled codes are kept for 12 months from each sign-in, or until your account is erased.</li>
            <li><strong>Free trials:</strong> a scrambled code made from your website&apos;s address, and the date its trial started, kept for 12 months from that date even if your account is deleted. It isn&apos;t linked to your account, and we use it only to give each website one free trial.</li>
            <li><strong>Webhook delivery logs:</strong> deleted after 30 days.</li>
          </ul>

          <h2>7. Your rights</h2>
          <p>Under UK GDPR you have the right to:</p>
          <ul>
            <li><strong>Access</strong> the personal data we hold about you</li>
            <li><strong>Correct</strong> inaccurate data</li>
            <li><strong>Erase</strong> your data (&ldquo;right to be forgotten&rdquo;) where no overriding legal obligation requires us to keep it</li>
            <li><strong>Restrict</strong> processing in certain circumstances</li>
            <li><strong>Data portability</strong> — receive a copy of your data in a structured, machine-readable format</li>
            <li><strong>Object</strong> to processing based on legitimate interests</li>
            <li><strong>Withdraw consent</strong> for analytics at any time without affecting prior processing</li>
          </ul>
          <p>
            You can download a copy of your data from your Account page. To exercise any of these rights, email <a href={`mailto:${CONTACT_EMAIL}`}>{CONTACT_EMAIL}</a>.
            We will respond within 30 days. You also have the right to lodge a complaint with the
            UK&apos;s supervisory authority, the{" "}
            <a href="https://ico.org.uk" target="_blank" rel="noreferrer">Information Commissioner&apos;s Office (ICO)</a>.
          </p>

          <h2>8. Cookies</h2>
          <p>We use the following cookies, and similar storage in your browser:</p>
          <div className="overflow-x-auto">
          <table>
            <thead>
              <tr><th>Cookie</th><th>Purpose</th><th>Duration</th><th>Consent required</th></tr>
            </thead>
            <tbody>
              <tr><td><code>hc-theme</code></td><td>Saves your light/dark theme preference</td><td>1 year</td><td>No (functional)</td></tr>
              <tr><td><code>hc-cookie-consent</code></td><td>Records your cookie consent choice</td><td>1 year</td><td>No (functional)</td></tr>
              <tr><td><code>hc-checked-site</code></td><td>If you choose to create an account after a free website check, keeps the address you checked so you needn&apos;t type it again</td><td>1 day</td><td>No (functional)</td></tr>
              <tr><td><code>hc-browser</code></td><td>Once you&apos;ve signed in, a random value we recognise this browser by, so we can warn you about a sign-in from another</td><td>Until you clear it</td><td>No (security)</td></tr>
              <tr><td><code>hc-last-used</code></td><td>Once you&apos;ve signed in, the time you last used the dashboard, so it can hide itself when nobody is there</td><td>Until you clear it</td><td>No (functional)</td></tr>
              <tr><td><code>hc-install-hint</code></td><td>Remembers that you dismissed the &ldquo;add to your home screen&rdquo; tip</td><td>Until you clear it</td><td>No (functional)</td></tr>
              <tr><td>Offline page (<code>hc-offline-v1</code>)</td><td>Once you&apos;ve signed in, shows a message when you have no connection. Holds that one page, none of your data</td><td>Until you clear it</td><td>No (functional)</td></tr>
              <tr><td>Supabase auth cookies</td><td>Maintains your signed-in session</td><td>Session / 7 days</td><td>No (essential)</td></tr>
              <tr><td>Google Analytics (<code>_ga</code>, <code>_gid</code>)</td><td>Usage analytics</td><td>Up to 2 years</td><td>Yes</td></tr>
            </tbody>
          </table>
          </div>

          <h2>9. Security</h2>
          <p>
            We apply TLS encryption in transit, row-level security on all database tables, and
            regular automated security scanning against our own infrastructure. Sensitive credentials
            are stored as environment variables, never in source code. Despite these measures, no
            system is completely secure — if you believe you&apos;ve found a vulnerability in our
            platform, please disclose it responsibly to <a href={`mailto:${CONTACT_EMAIL}`}>{CONTACT_EMAIL}</a>.
          </p>

          <h2>10. Changes to this policy</h2>
          <p>
            We may update this policy from time to time. The &ldquo;Last updated&rdquo; date at the top
            will reflect any changes. Material changes will be communicated by email to registered users.
          </p>

          <h2>11. Contact</h2>
          <p>
            {COMPANY}<br />
            {COMPANY_LOCATION}<br />
            <a href={`mailto:${CONTACT_EMAIL}`}>{CONTACT_EMAIL}</a>
          </p>
        </div>
      </div>
    </div>
  );
}
