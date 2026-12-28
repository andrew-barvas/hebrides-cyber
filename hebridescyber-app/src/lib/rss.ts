// RSS 2.0, shared by the blog feed (/feed.xml) and the threats feed
// (/threats/feed.xml). Hand-rolled: a <channel> is a small, fixed shape.
export type FeedItem = { title: string; url: string; description: string; date: string };

/** XML text-node escaping: everything below lands in an element's text, never an attribute. */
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

/** Newest first. The sort is stable, so items with the same date keep their order. */
export function newestItems(items: FeedItem[], max: number): FeedItem[] {
  const time = (iso: string) => (Number.isFinite(Date.parse(iso)) ? Date.parse(iso) : 0);
  return [...items].sort((x, y) => time(y.date) - time(x.date)).slice(0, max);
}

export function renderRss(channel: { title: string; link: string; description: string; now: Date }, items: FeedItem[]): string {
  const entries = items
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
    <title>${escapeXml(channel.title)}</title>
    <link>${escapeXml(channel.link)}</link>
    <description>${escapeXml(channel.description)}</description>
    <lastBuildDate>${channel.now.toUTCString()}</lastBuildDate>
${entries}
  </channel>
</rss>
`;
}

export function rssResponse(xml: string): Response {
  return new Response(xml, {
    headers: {
      "Content-Type": "application/rss+xml; charset=utf-8",
      // Readers may keep a copy for 15 minutes; nothing in between caches it.
      "Cache-Control": "public, max-age=900",
    },
  });
}
