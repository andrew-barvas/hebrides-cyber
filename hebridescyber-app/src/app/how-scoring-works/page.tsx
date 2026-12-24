// How the score and the "fix this first" order are worked out. Every number is
// read from the code that uses it (riskScore.ts, estatePriority.ts), so this
// page can't say something the product doesn't do.
import type { Metadata } from "next";
import Link from "next/link";
import { Card, CardTitle } from "@/components/ui/card";
import { CRITICALITY_MULTIPLIER, INTERNET_FACING_MULTIPLIER, LIVE_HOST_MULTIPLIER, NON_PRODUCTION_MULTIPLIER, WAF_MULTIPLIER, exploitabilityMultiplier } from "@/lib/estatePriority";
import * as score from "@/lib/scanners/riskScore";

export const metadata: Metadata = {
  title: "How Scoring Works — Hebrides Cyber",
  description: "How we work out your security score and what to fix first: the points, the multipliers and what we don't count.",
  alternates: { canonical: "/how-scoring-works" },
};

const percent = (n: number) => `${Math.round(n * 100)}%`;
const times = (n: number) => `×${n}`;
const rating = (value: number) => exploitabilityMultiplier({ exploitabilityAssessment: { score: value, confidence: "high" }, knownExploited: false } as Parameters<typeof exploitabilityMultiplier>[0]);
const EXAMPLE = score.findingPenalty({ severity: "high" });
const EXAMPLE_KEV = score.findingPenalty({ severity: "high", threatIntel: { knownExploited: true } });

function Rows({ caption, rows }: { caption: string; rows: Array<[string, string]> }) {
  return (
    <table className="w-full text-left text-sm">
      <caption className="mb-2 text-left text-sm font-semibold text-cybertext">{caption}</caption>
      <tbody>
        {rows.map(([what, effect]) => (
          <tr key={what} className="border-t border-cyberborder">
            <th scope="row" className="py-2 pr-4 font-normal text-cybertext/80">
              {what}
            </th>
            <td className="whitespace-nowrap py-2 text-right font-mono text-cybertext">{effect}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export default function HowScoringWorksPage() {
  return (
    <div className="min-h-screen bg-cyberbg px-6 py-16 text-cybertext">
      <div className="mx-auto max-w-3xl space-y-8">
        <header>
          <h1 className="text-4xl font-bold">How scoring works</h1>
          <p className="mt-4 text-cybertext/80">
            Your score starts at 100. Each issue we find takes points off, and it never goes below 0. The same issues always give the same score, and no AI is involved. An issue you mark as a false positive stops counting from the next scan.
          </p>
        </header>

        <Card className="space-y-6">
          <CardTitle as="h2">Your security score</CardTitle>
          <Rows
            caption="Points off for each issue"
            rows={[
              ["Critical", String(score.SEVERITY_PENALTY.critical)],
              ["High", String(score.SEVERITY_PENALTY.high)],
              ["Medium", String(score.SEVERITY_PENALTY.medium)],
              ["Low", String(score.SEVERITY_PENALTY.low)],
              ["For information", String(score.SEVERITY_PENALTY.info)],
            ]}
          />
          <Rows
            caption="What changes those points, for a published vulnerability"
            rows={[
              ["Known to be used in attacks (CISA's KEV list)", times(score.KEV_MULTIPLIER)],
              ["Known to be used in ransomware attacks", times(score.KEV_RANSOMWARE_MULTIPLIER)],
              [`${percent(score.EPSS_HIGH)} or more likely to be attacked in the next 30 days (EPSS)`, times(score.EPSS_HIGH_MULTIPLIER)],
              [`${percent(score.EPSS_ELEVATED)} to ${percent(score.EPSS_HIGH)} likely`, times(score.EPSS_ELEVATED_MULTIPLIER)],
              [`Less than ${percent(score.EPSS_NEGLIGIBLE)} likely, and not on the KEV list`, times(score.EPSS_NEGLIGIBLE_MULTIPLIER)],
            ]}
          />
          <p className="text-sm text-cybertext/80">
            For example, a high issue takes off {EXAMPLE} points, or {EXAMPLE_KEV} if attackers are already using it. If the vulnerability&apos;s published CVSS rating is worse than ours, we use that rating&apos;s points. One issue never takes off more than {score.MAX_PENALTY_PER_FINDING}.
          </p>
          <Rows caption="What we call each score" rows={score.SCORE_BANDS.map((b, i) => [b.label, `${b.min} to ${i === 0 ? 100 : score.SCORE_BANDS[i - 1].min - 1}`])} />
        </Card>

        <Card className="space-y-6">
          <CardTitle as="h2">What to fix first</CardTitle>
          <p className="text-sm text-cybertext/80">Your dashboard ranks open issues across all your sites. Each starts with the points above, then we multiply by whatever we know about where it is. The reason is shown beside each one.</p>
          <Rows
            caption="What moves an issue up or down"
            rows={[
              ["You marked the site as high importance", times(CRITICALITY_MULTIPLIER.high)],
              ["You marked the site as low importance", times(CRITICALITY_MULTIPLIER.low)],
              ["It's a staging, development or test site", times(NON_PRODUCTION_MULTIPLIER)],
              ["It's on a service open to the internet, such as a database port", times(INTERNET_FACING_MULTIPLIER)],
              ["We saw the site answering", times(LIVE_HOST_MULTIPLIER)],
              ["A web firewall is in front, and it's the kind of attack one helps with", times(WAF_MULTIPLIER)],
              ["How easy it looks to exploit, where we've rated it", `${times(rating(0))} to ${times(rating(100))}`],
            ]}
          />
          <p className="text-sm text-cybertext/80">Issues you&apos;ve accepted, snoozed or marked as a false alarm leave this list. A web firewall never moves down an issue that&apos;s on the KEV list.</p>
        </Card>

        <Card className="space-y-3">
          <CardTitle as="h2">What the score can&apos;t tell you</CardTitle>
          <ul className="list-disc space-y-2 pl-5 text-sm text-cybertext/80">
            <li>It covers what our automated checks can see. A score of 100 means they found nothing to fix, not that a site is secure.</li>
            <li>If a check can&apos;t run, it takes no points off. Look at what was checked as well as the score.</li>
            <li>When we don&apos;t know something, such as how likely an attack is, it doesn&apos;t move the score either way.</li>
            <li>It isn&apos;t a certificate, an audit or a penetration test.</li>
          </ul>
        </Card>

        <p className="text-sm text-cybertext/80">
          See{" "}
          <Link href="/what-we-check" className="text-neon underline hover:no-underline">
            everything we check
          </Link>
          .
        </p>
      </div>
    </div>
  );
}
