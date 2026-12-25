// RSS 2.0 feed of threats only (GET /threats/feed.xml): our own published
// advisories and the automatic list, one item each, newest first. The blog feed
// (/feed.xml) announces the automatic list once a day instead, so it can't push
// the posts out. A vulnerability we have written an advisory for appears once,
// as the advisory.
//
// Off with the pages themselves: 404 while the public pages are off. A read that
// fails is a 503, so a reader keeps what it has instead of seeing an empty feed.
import { renderRss, newestItems, rssResponse, type FeedItem } from "@/lib/rss";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { advisoryUrl, firstSentence } from "@/lib/threatWatch/advisoryText";
import { listPublicAdvisories, type PublicAdvisory } from "@/lib/threatWatch/publicAdvisories";
import { listVulns, publicSwitches, reviewedByCve, UNNAMED_PRODUCT, vulnSlug, type PublicVuln } from "@/lib/threatWatch/publicVulns";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
const MAX_ITEMS = 100;

export const dynamic = "force-dynamic";

function vulnEntry(v: PublicVuln): FeedItem {
  const product = v.product === UNNAMED_PRODUCT ? null : v.product;
  const affects = product && v.vendor && !product.startsWith(v.vendor) ? `${v.vendor} ${product}` : (product ?? v.vendor);
  const facts = [v.exploited && "Being exploited.", v.ransomware && "Used in ransomware attacks.", affects && `Affects ${affects}.`, v.score !== null && `CVSS ${v.score.toFixed(1)}.`];
  return { title: `${v.cveId}: ${v.name}`, url: `${SITE_URL}/threats/${vulnSlug(v.cveId)}`, description: facts.filter(Boolean).join(" "), date: `${v.date}T12:00:00Z` };
}

export function threatItems(advisories: PublicAdvisory[], vulns: PublicVuln[]): FeedItem[] {
  const published = advisories.filter((a) => a.status === "published");
  const reviewed = reviewedByCve(published);
  return newestItems(
    [
      ...published.map((a) => ({ title: `Advisory: ${a.name}`, url: advisoryUrl(a.slug), description: firstSentence(a.summary), date: a.versionPublishedAt })),
      ...vulns.filter((v) => !reviewed.has(v.cveId)).map(vulnEntry),
    ],
    MAX_ITEMS
  );
}

const unavailable = () => new Response("The feed couldn't be loaded. Please try again later.", { status: 503, headers: { "Retry-After": "600", "Cache-Control": "no-store" } });

export async function GET(): Promise<Response> {
  const on = await publicSwitches(supabaseAdmin);
  if (!on) return unavailable();
  if (!on.pages) return new Response("Not found", { status: 404 });
  const [advisories, list] = await Promise.all([listPublicAdvisories(supabaseAdmin), on.list ? listVulns(supabaseAdmin) : null]);
  if (!advisories.ok || (list && !list.ok)) return unavailable();
  return rssResponse(
    renderRss(
      { title: "Threat advisories | Hebrides Cyber", link: `${SITE_URL}/threats`, description: "Serious software vulnerabilities and the ones attackers are using now, with what to do about each.", now: new Date() },
      threatItems(advisories.value, list?.value.vulns ?? [])
    )
  );
}
