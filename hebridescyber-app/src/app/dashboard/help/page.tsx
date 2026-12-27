"use client";

import Link from "next/link";
import SupportForm from "@/components/SupportForm";
import { useAppSession } from "@/components/app-shell/AppShell";
import { Card, CardTitle } from "@/components/ui/card";
import { PageHeader } from "@/components/ui/page-header";
import { statusPageUrl } from "@/lib/statusPage";
import { REPLY_TIME, SUPPORT_HOURS } from "@/lib/support";

const GUIDES = [
  { href: "/how-scoring-works", label: "How your score is worked out" },
  { href: "/what-we-check", label: "What each scan checks" },
  { href: "/scan-traffic", label: "How to recognise our scans in your logs" },
  { href: "/dashboard/alerts", label: "Which emails and alerts we send, and how to stop them" },
  { href: "/docs/ci", label: "Checking your build pipeline" },
  { href: "/docs/api", label: "Using the API" },
];

const linkClass = "text-neon underline-offset-2 hover:underline";

export default function HelpPage() {
  const { accessToken, email } = useAppSession();
  const status = statusPageUrl();

  return (
    <div className="space-y-6">
      <PageHeader eyebrow="$ ./help" title="Help" description={`Ask us anything about your account or your results. We aim to reply ${REPLY_TIME}.`} />
      <div className="grid gap-6 lg:grid-cols-[2fr_1fr]">
        <Card>
          <CardTitle className="mb-4">Send us a message</CardTitle>
          <SupportForm token={accessToken} email={email} />
        </Card>
        <div className="space-y-6">
          <Card>
            <CardTitle className="mb-3">Support hours</CardTitle>
            <p className="text-sm text-cybertext">{SUPPORT_HOURS}.</p>
            <p className="mt-2 text-sm text-cybermuted">
              You can also email{" "}
              <a href="mailto:admin@hebridescyber.co.uk" className={linkClass}>
                admin@hebridescyber.co.uk
              </a>
              .
            </p>
            {status && (
              <p className="mt-2 text-sm">
                <a href={status} target="_blank" rel="noreferrer noopener" className={linkClass}>
                  Is there a problem with our service?
                </a>
              </p>
            )}
          </Card>
          <Card>
            <CardTitle className="mb-3">Guides</CardTitle>
            <ul className="space-y-2 text-sm">
              {GUIDES.map(({ href, label }) => (
                <li key={href}>
                  <Link href={href} className={linkClass}>
                    {label}
                  </Link>
                </li>
              ))}
            </ul>
          </Card>
        </div>
      </div>
    </div>
  );
}
