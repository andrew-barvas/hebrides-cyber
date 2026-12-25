import { describe, it, expect, vi } from "vitest";

const { fromMock } = vi.hoisted(() => ({ fromMock: vi.fn() }));
vi.mock("@/lib/supabaseClient", () => ({ supabase: { from: fromMock } }));
const adv = vi.hoisted(() => ({
  enabled: false,
  result: { ok: true, value: [] } as { ok: true; value: unknown[] } | { ok: false; error: string },
  window: null as null | [string, string],
}));
vi.mock("@/lib/supabaseAdmin", () => ({ supabaseAdmin: {} }));
const exploited = vi.hoisted(() => ({ enabled: false, result: { ok: true, value: null } as { ok: boolean; value?: unknown; error?: string } }));
vi.mock("@/lib/threatWatch/publicVulns", async (original) => ({
  ...(await original<typeof import("@/lib/threatWatch/publicVulns")>()),
  autoListEnabled: () => Promise.resolve(exploited.enabled),
  listVulns: () => Promise.resolve(exploited.result),
}));
vi.mock("@/lib/threatWatch/publicAdvisories", () => ({
  publicAdvisoriesEnabled: () => Promise.resolve(adv.enabled),
  listAdvisoriesFirstPublishedBetween: (_c: unknown, from: string, to: string) => {
    adv.window = [from, to];
    return Promise.resolve(adv.result);
  },
}));

import { escapeXml } from "@/lib/rss";
import { buildFeedXml, dynamic, GET } from "./route";

describe("escapeXml", () => {
  it("escapes &, < and >", () => {
    expect(escapeXml("Tom & Jerry <script> x > y")).toBe("Tom &amp; Jerry &lt;script&gt; x &gt; y");
  });

  it("leaves ordinary text untouched", () => {
    expect(escapeXml("A plain title, with punctuation.")).toBe("A plain title, with punctuation.");
  });
});

describe("buildFeedXml", () => {
  const now = new Date("2026-06-15T12:00:00Z");

  it("builds a valid channel with title, link and description", () => {
    const xml = buildFeedXml([], now);
    expect(xml).toContain("<title>Security Weekly — Hebrides Cyber</title>");
    expect(xml).toContain("<link>https://www.hebridescyber.co.uk/blog</link>");
    expect(xml).toContain("<description>Cybersecurity insights for small businesses and SaaS teams, grounded in real scan data.</description>");
    expect(xml).toContain(`<lastBuildDate>${now.toUTCString()}</lastBuildDate>`);
    expect(xml.startsWith('<?xml version="1.0" encoding="UTF-8"?>')).toBe(true);
  });

  it("renders one <item> per post with title, link, guid, description and pubDate", () => {
    const xml = buildFeedXml(
      [
        { slug: "cyber-brief-2026-06-15", title: "Daily Brief", excerpt: "Today's roundup", meta_description: null, published_at: "2026-06-15T07:00:00Z" },
      ],
      now
    );
    expect(xml).toContain("<title>Daily Brief</title>");
    expect(xml).toContain("<link>https://www.hebridescyber.co.uk/blog/cyber-brief-2026-06-15</link>");
    expect(xml).toContain('<guid isPermaLink="true">https://www.hebridescyber.co.uk/blog/cyber-brief-2026-06-15</guid>');
    expect(xml).toContain("<description>Today's roundup</description>");
    expect(xml).toContain("<pubDate>Mon, 15 Jun 2026 07:00:00 GMT</pubDate>");
  });

  it("prefers meta_description over excerpt when both are present", () => {
    const xml = buildFeedXml(
      [{ slug: "week-of-2026-06-15", title: "Weekly", excerpt: "excerpt text", meta_description: "SEO description", published_at: "2026-06-15T07:00:00Z" }],
      now
    );
    expect(xml).toContain("<description>SEO description</description>");
    expect(xml).not.toContain("excerpt text");
  });

  it("falls back to excerpt when meta_description is empty", () => {
    const xml = buildFeedXml(
      [{ slug: "week-of-2026-06-15", title: "Weekly", excerpt: "excerpt text", meta_description: "", published_at: "2026-06-15T07:00:00Z" }],
      now
    );
    expect(xml).toContain("<description>excerpt text</description>");
  });

  it("omits pubDate rather than emitting an invalid date for an unparseable published_at", () => {
    const xml = buildFeedXml([{ slug: "x", title: "X", excerpt: null, meta_description: null, published_at: "not-a-date" }], now);
    expect(xml).not.toContain("<pubDate>");
    expect(xml).not.toContain("Invalid Date");
  });

  it("escapes XML-unsafe characters in titles and descriptions", () => {
    const xml = buildFeedXml(
      [{ slug: "x", title: "SQL Injection & You <2026>", excerpt: "Stay safe & secure", meta_description: null, published_at: "2026-06-15T07:00:00Z" }],
      now
    );
    expect(xml).toContain("<title>SQL Injection &amp; You &lt;2026&gt;</title>");
    expect(xml).toContain("<description>Stay safe &amp; secure</description>");
  });

  it("combines daily-brief and weekly-newsletter posts in the order given", () => {
    const xml = buildFeedXml(
      [
        { slug: "week-of-2026-06-09", title: "Weekly", excerpt: "w", meta_description: null, published_at: "2026-06-09T07:00:00Z" },
        { slug: "cyber-brief-2026-06-08", title: "Daily", excerpt: "d", meta_description: null, published_at: "2026-06-08T07:00:00Z" },
      ],
      now
    );
    expect(xml.indexOf("Weekly")).toBeLessThan(xml.indexOf("Daily"));
  });

  it("renders an empty <channel> with no items for an empty post list", () => {
    const xml = buildFeedXml([], now);
    expect(xml).not.toContain("<item>");
  });
});

describe("GET", () => {
  it("is rendered on every request, not served from a cache only a deploy refreshes", () => {
    expect(dynamic).toBe("force-dynamic");
  });

  it("queries only published posts, newest first, and returns an RSS content type", async () => {
    const limit = vi.fn().mockResolvedValue({
      data: [{ slug: "cyber-brief-2026-06-15", title: "Daily Brief", excerpt: "roundup", meta_description: null, published_at: "2026-06-15T07:00:00Z" }],
    });
    const chain = {
      select: vi.fn(() => chain),
      eq: vi.fn(() => chain),
      not: vi.fn(() => chain),
      order: vi.fn(() => ({ limit })),
    };
    fromMock.mockReturnValue(chain);

    const res = await GET();
    const body = await res.text();

    expect(res.headers.get("Content-Type")).toBe("application/rss+xml; charset=utf-8");
    expect(res.headers.get("Cache-Control")).toBe("public, max-age=900");
    expect(body).toContain("Daily Brief");
    expect(chain.eq).toHaveBeenCalledWith("status", "published");
    expect(chain.not).toHaveBeenCalledWith("published_at", "is", null);
  });

  it("returns a valid empty feed when the query fails (data undefined)", async () => {
    const chain = {
      select: vi.fn(() => chain),
      eq: vi.fn(() => chain),
      not: vi.fn(() => chain),
      order: vi.fn(() => ({ limit: vi.fn().mockResolvedValue({ data: null }) })),
    };
    fromMock.mockReturnValue(chain);

    const res = await GET();
    const body = await res.text();

    expect(res.ok).toBe(true);
    expect(body).not.toContain("<item>");
  });
});

describe("advisories in the feed", () => {
  const now = new Date("2026-12-20T12:00:00Z");
  const advisory = { slug: "nemesiis", name: "NemesIIS <IIS> & co", summary: "Remote code execution in IIS. Patch now.", firstPublishedAt: "2026-12-18T09:00:00Z" };
  const post = { slug: "cyber-brief-2026-12-19", title: "Daily Brief", excerpt: "Roundup", meta_description: null, published_at: "2026-12-19T07:00:00Z" };

  it("turns an advisory into an item with its own title, link, first-sentence description and first-publish date", () => {
    const xml = buildFeedXml([], now, [advisory]);
    expect(xml).toContain("<title>Advisory: NemesIIS &lt;IIS&gt; &amp; co</title>");
    expect(xml).toContain("<link>https://www.hebridescyber.co.uk/threats/nemesiis</link>");
    expect(xml).toContain('<guid isPermaLink="true">https://www.hebridescyber.co.uk/threats/nemesiis</guid>');
    expect(xml).toContain("<description>Remote code execution in IIS.</description>");
    expect(xml).toContain(`<pubDate>${new Date("2026-12-18T09:00:00Z").toUTCString()}</pubDate>`);
  });

  it("merges posts and advisories newest first", () => {
    const xml = buildFeedXml([post], now, [advisory, { ...advisory, slug: "newest", name: "Newest", firstPublishedAt: "2026-12-20T08:00:00Z" }]);
    const order = [...xml.matchAll(/<link>(https:[^<]+)<\/link>/g)].map((m) => m[1]).slice(1);
    expect(order).toEqual(["https://www.hebridescyber.co.uk/threats/newest", "https://www.hebridescyber.co.uk/blog/cyber-brief-2026-12-19", "https://www.hebridescyber.co.uk/threats/nemesiis"]);
  });

  it("caps the merged list at 50 items", () => {
    const many = Array.from({ length: 60 }, (_, i) => ({ ...advisory, slug: `a${i}`, firstPublishedAt: new Date(Date.UTC(2026, 10, 1 + (i % 28))).toISOString() }));
    expect(buildFeedXml([post], now, many).match(/<item>/g)).toHaveLength(50);
  });

  it("is byte-identical for posts alone", () => {
    expect(buildFeedXml([post], now, [])).toBe(buildFeedXml([post], now));
  });

  it("GET asks for the last 30 days of advisories only when the pages are on", async () => {
    fromMock.mockReturnValue({ select: () => ({ eq: () => ({ not: () => ({ order: () => ({ limit: () => Promise.resolve({ data: [post] }) }) }) }) }) });
    adv.enabled = true;
    adv.result = { ok: true, value: [advisory] };
    adv.window = null;
    const xml = await (await GET()).text();
    expect(xml).toContain("/threats/nemesiis");
    const [from, to] = adv.window ?? ["", ""];
    expect(Date.parse(to) - Date.parse(from)).toBe(30 * 24 * 60 * 60 * 1000);

    adv.result = { ok: false, error: "boom" };
    expect(await (await GET()).text()).not.toContain("/threats/");
    adv.enabled = false;
    adv.window = null;
    expect(await (await GET()).text()).not.toContain("/threats/");
    expect(adv.window).toBeNull();
  });
});

describe("automatic vulnerabilities in the feed", () => {
  const v = (cveId: string, date: string, product: string, exploited = true) => ({ cveId, date, product, name: "n", kind: "other", vendor: null, exploited, ransomware: false, score: null, sources: ["cisa"], description: null, vendorLinks: [], vendorFacts: [] });

  it("announces each of the last 14 days once, however many there were", async () => {
    fromMock.mockReturnValue({ select: () => ({ eq: () => ({ not: () => ({ order: () => ({ limit: () => Promise.resolve({ data: [] }) }) }) }) }) });
    const day = (ago: number) => new Date(Date.now() - ago * 86_400_000).toISOString().slice(0, 10);
    adv.enabled = false;
    exploited.enabled = true;
    exploited.result = { ok: true, value: { vulns: [v("CVE-2026-1", day(1), "Mitel MiCollab"), v("CVE-2026-2", day(1), "Acronis Backup", false), v("CVE-2026-3", day(2), "Drupal Core", false), v("CVE-2026-4", day(20), "Old")] } };
    const xml = await (await GET()).text();
    expect(xml.match(/<item>/g)).toHaveLength(2);
    expect(xml).toContain("<title>2 serious vulnerabilities, ");
    expect(xml).toContain("<title>1 serious vulnerability, ");
    expect(xml).toContain("<description>1 being exploited. Affected: Mitel MiCollab, Acronis Backup.</description>");
    expect(xml).toContain("<description>Affected: Drupal Core.</description>");
    expect(xml).toContain(`<guid isPermaLink="true">https://www.hebridescyber.co.uk/threats#added-${day(1)}</guid>`);

    exploited.result = { ok: false, error: "down" };
    expect(await (await GET()).text()).not.toContain("<item>");
    exploited.enabled = false;
  });
});
