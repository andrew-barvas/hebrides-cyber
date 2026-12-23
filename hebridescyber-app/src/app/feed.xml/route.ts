// RSS 2.0 feed for the blog. Both the daily "cyber brief" and weekly
// newsletter posts live in the same blog_posts table, differentiated only
// by slug prefix (see CLAUDE.md's "Content generation" section) — this
// feed lists both together, newest first, exactly as the blog index and
// sitemap already do.
//
// Hand-rolled XML, no dependency: this codebase already hand-rolls the
// smaller XML/feed-adjacent surfaces it touches rather than adding a
// library for them (src/lib/newsletter.ts parses third-party security-news
// RSS with regex, not a parser dependency) and an RSS <channel> is a small,
// fixed shape.
//
// Kept in sync with sitemap.ts's query: same status/published_at filter,
// same blog/<slug> URL construction, so a feed item never points at a post
// the site itself would 404 on.
import { supabase } from "@/lib/supabaseClient";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { listAdvisoriesFirstPublishedBetween, publicAdvisoriesEnabled, type AdvisoryLink } from "@/lib/threatWatch/publicAdvisories";
import { autoListEnabled, listVulns, vulnItem } from "@/lib/threatWatch/publicVulns";
import { groupByDay, type ItemDay } from "@/lib/threatWatch/vulnFilter";
import { advisoryDate, advisoryUrl, firstSentence } from "@/lib/threatWatch/advisoryText";

const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
const FEED_TITLE = "Security Weekly — Hebrides Cyber";
const FEED_DESCRIPTION = "Cybersecurity insights for small businesses and SaaS teams, grounded in real scan data.";
/** Most-recent posts only — an RSS reader wants new items, not the full archive. */
const MAX_ITEMS = 50;

// Rendered on every request. The old hourly cache (revalidate = 3600) was
// never refreshed on Azure Static Web Apps, only replaced by the next deploy,
// so the feed sat on 20 November 2026 for weeks while briefs kept publishing.
export const dynamic = "force-dynamic";

type FeedPost = {
  slug: string;
  title: string;
  excerpt: string | null;
  meta_description: string | null;
  published_at: string;
};

/** XML text-node escaping. Covers the characters that are ever unsafe inside an element's text content (attribute-only escapes like &apos; aren't needed here — every field below lands in a text node, never an attribute). */
export function escapeXml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

/** RFC 822 date, the format RSS's <pubDate> requires. Returns null for an unparseable value rather than emitting "Invalid Date". */
function rfc822(iso: string): string | null {
  const t = Date.parse(iso);
  return Number.isFinite(t) ? new Date(t).toUTCString() : null;
}

/** A public threat advisory first published recently (docs/superpowers/specs/2026-12-19-public-threat-advisories-design.md). */
export type FeedAdvisory = AdvisoryLink;

/** How far back the feed announces advisories. Re-publishes never add an item: it is keyed on first publish. */
export const ADVISORY_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;

/** Days of automatic entries announced. One item a day, not one a CVE: five a day would push the blog out of the feed. */
export const VULN_FEED_DAYS = 14;

/** "4 serious vulnerabilities, 23 Dec 2026", linking to that day on /threats. */
function dayItem(day: ItemDay): FeedItem {
  const n = day.count;
  const exploited = day.groups.flatMap((g) => g.items).filter((i) => i.exploited).length;
  return {
    title: `${n} serious ${n === 1 ? "vulnerability" : "vulnerabilities"}, ${advisoryDate(day.date)}`,
    url: `${SITE_URL}/threats#added-${day.date}`,
    description: `${exploited > 0 ? `${exploited} being exploited. ` : ""}Affected: ${day.groups.map((g) => g.product).join(", ")}.`,
    date: `${day.date}T12:00:00Z`,
  };
}

type FeedItem = { title: string; url: string; description: string; date: string };

export function buildFeedXml(posts: FeedPost[], now: Date, advisories: FeedAdvisory[] = [], days: ItemDay[] = []): string {
  let entries: FeedItem[] = posts.map((post) => ({
    title: post.title,
    url: `${SITE_URL}/blog/${post.slug}`,
    description: post.meta_description || post.excerpt || "",
    date: post.published_at,
  }));
  if (advisories.length > 0 || days.length > 0) {
    // Posts arrive newest first; advisories and days of vulnerabilities are merged in by date. A stable sort keeps same-date order.
    const time = (iso: string) => (Number.isFinite(Date.parse(iso)) ? Date.parse(iso) : 0);
    entries = [
      ...entries,
      ...advisories.map((a) => ({ title: `Advisory: ${a.name}`, url: advisoryUrl(a.slug), description: firstSentence(a.summary), date: a.firstPublishedAt })),
      ...days.map(dayItem),
    ]
      .sort((x, y) => time(y.date) - time(x.date))
      .slice(0, MAX_ITEMS);
  }
  const items = entries
    .map((item) => {
      const pubDate = rfc822(item.date);
      return `    <item>
      <title>${escapeXml(item.title)}</title>
      <link>${escapeXml(item.url)}</link>
      <guid isPermaLink="true">${escapeXml(item.url)}</guid>
      <description>${escapeXml(item.description)}</description>${pubDate ? `\n      <pubDate>${pubDate}</pubDate>` : ""}
    </item>`;
    })
    .join("\n");

  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>${escapeXml(FEED_TITLE)}</title>
    <link>${escapeXml(SITE_URL)}/blog</link>
    <description>${escapeXml(FEED_DESCRIPTION)}</description>
    <lastBuildDate>${now.toUTCString()}</lastBuildDate>
${items}
  </channel>
</rss>
`;
}

export async function GET(): Promise<Response> {
  const { data } = await supabase
    .from("blog_posts")
    .select("slug, title, excerpt, meta_description, published_at")
    .eq("status", "published")
    .not("published_at", "is", null)
    .order("published_at", { ascending: false })
    .limit(MAX_ITEMS);

  const now = new Date();
  const [advisories, days] = await Promise.all([recentAdvisories(now), recentVulns(now)]);
  const xml = buildFeedXml((data ?? []) as FeedPost[], now, advisories, days);
  return new Response(xml, {
    headers: {
      "Content-Type": "application/rss+xml; charset=utf-8",
      // Readers may keep a copy for 15 minutes; nothing in between caches it.
      "Cache-Control": "public, max-age=900",
    },
  });
}

/** The last VULN_FEED_DAYS days of the automatic list; none while it is off or can't be read. */
async function recentVulns(now: Date): Promise<ItemDay[]> {
  if (!(await autoListEnabled(supabaseAdmin))) return [];
  const result = await listVulns(supabaseAdmin);
  if (!result.ok) return [];
  const cutoff = new Date(now.getTime() - VULN_FEED_DAYS * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  return groupByDay(result.value.vulns.filter((v) => v.date >= cutoff).map((v) => vulnItem(v)));
}

/** Advisories first published in the last 30 days, through the service role; none while the pages are off or the read fails. */
async function recentAdvisories(now: Date): Promise<FeedAdvisory[]> {
  if (!(await publicAdvisoriesEnabled(supabaseAdmin))) return [];
  // The window ends at the next whole minute, so repeated requests share one cached read.
  const to = Math.ceil(now.getTime() / 60_000) * 60_000;
  const result = await listAdvisoriesFirstPublishedBetween(supabaseAdmin, new Date(to - ADVISORY_WINDOW_MS).toISOString(), new Date(to).toISOString());
  return result.ok ? result.value : [];
}
