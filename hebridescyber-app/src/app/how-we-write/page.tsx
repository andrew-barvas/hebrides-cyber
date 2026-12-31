// How blog posts are made, checked and corrected (CM-03). The sources are read
// from the code that fetches them, so this page can't list one we don't use.
import type { Metadata } from "next";
import Link from "next/link";
import { Card, CardTitle } from "@/components/ui/card";
import { CLOUD_STATUS_FEEDS, SECURITY_NEWS_FEEDS } from "@/lib/newsletter";

export const metadata: Metadata = {
  title: "How We Write Our Posts — Hebrides Cyber",
  description: "Where our security posts come from, when AI is involved, what is checked before they go out and how we correct mistakes.",
  alternates: { canonical: "/how-we-write" },
};

const names = (feeds: Array<{ name: string }>) => feeds.map((f) => f.name).join(", ");
const LIST = "list-disc space-y-2 pl-5 text-sm text-cybertext/80";

export default function HowWeWritePage() {
  return (
    <div className="min-h-screen bg-cyberbg px-6 py-16 text-cybertext">
      <div className="mx-auto max-w-3xl space-y-8">
        <header>
          <h1 className="text-4xl font-bold">How we write our posts</h1>
          <p className="mt-4 text-cybertext/80">
            Our daily brief and weekly roundup are put together automatically. Each one says so under its title, and says if AI drafted it.
          </p>
        </header>

        <Card className="space-y-3">
          <CardTitle as="h2">Where the facts come from</CardTitle>
          <ul className={LIST}>
            <li>Flaws known to be used in attacks: the KEV list from CISA, the US cyber security agency.</li>
            <li>New serious flaws: the US National Vulnerability Database.</li>
            <li>News: {names(SECURITY_NEWS_FEEDS)}.</li>
            <li>Outages: {names(CLOUD_STATUS_FEEDS)}.</li>
            <li>Totals from our own scans, with no customer or website named.</li>
          </ul>
          <p className="text-sm text-cybertext/80">Posts link to the articles and official pages they use, so you can check them yourself.</p>
        </Card>

        <Card className="space-y-3">
          <CardTitle as="h2">How each kind is written</CardTitle>
          <ul className={LIST}>
            <li>
              <strong className="font-semibold">Put together automatically, no AI.</strong> Fixed rules pick the stories and fill in our wording. These usually go out without a person reading them first.
            </li>
            <li>
              <strong className="font-semibold">Drafted by AI.</strong> The AI is given only the sources above. If its draft mentions a CVE number that isn&apos;t in them, we throw the draft away. The rest wait until a person has read and approved them.
            </li>
            <li>
              <strong className="font-semibold">No label.</strong> A person wrote it.
            </li>
          </ul>
          <p className="text-sm text-cybertext/80">
            We started recording this at the end of December 2026. Older daily and weekly posts say only that they were put together automatically.
          </p>
        </Card>

        <Card className="space-y-3">
          <CardTitle as="h2">What we check, and what can go wrong</CardTitle>
          <p className="text-sm text-cybertext/80">
            Before a daily or weekly post goes out, we check that it doesn&apos;t name a customer&apos;s website. We don&apos;t check the news itself: if a source gets something wrong, our post can repeat it.
          </p>
        </Card>

        <Card className="space-y-3">
          <CardTitle as="h2">Corrections</CardTitle>
          <p className="text-sm text-cybertext/80">
            If we get something wrong, we fix the post and add a dated note at the top saying what changed. If you spot a mistake,{" "}
            <Link href="/contact" className="text-neon underline hover:no-underline">
              tell us
            </Link>
            .
          </p>
        </Card>

        <p className="text-sm text-cybertext/80">
          <Link href="/blog" className="text-neon underline hover:no-underline">
            Read Security Weekly
          </Link>
        </p>
      </div>
    </div>
  );
}
