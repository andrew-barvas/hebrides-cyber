// Says so when the scanned address only redirects to another host. ZAP tests
// the address it is given and nothing else, so for such a target it saw
// redirects and not the site: "no problems found" would be misleading. We don't
// follow it there, because www and the bare domain are verified separately
// (verifiedDomains.ts) and active tests need the owner's permission per host.
import type { Finding } from "./index";
import type { CrawlResult } from "./crawler";
import { redirectOnlyTargetRemediation } from "./remediationText";

export function redirectOnlyFindings(targetUrl: string, crawl: CrawlResult | undefined): Finding[] {
  if (!crawl || crawl.status === "error") return [];
  const target = new URL(targetUrl).hostname;
  const landed = new URL(crawl.startUrl).hostname;
  // The crawler stops, with the 3xx page itself, at a redirect to another site.
  const start = crawl.pages[0];
  const leavesSite = start !== undefined && start.status >= 300 && start.status < 400;
  if (landed === target && !leavesSite) return [];
  const destination = landed === target ? null : landed;
  return [
    {
      checkId: "zap.redirect-only-target",
      severity: "info",
      title: `Active tests didn't reach your site: ${target} only redirects`,
      detail: `${target} sends every visitor on to ${destination ?? "another site"}. ZAP tests only the address it is given, so in this scan it checked the redirect and not the pages behind it.`,
      remediation: redirectOnlyTargetRemediation(destination),
    },
  ];
}
