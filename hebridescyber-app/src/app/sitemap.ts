import type { MetadataRoute } from "next";
import { supabase } from "@/lib/supabaseClient";
import { supabaseAdmin } from "@/lib/supabaseAdmin";
import { SITE_PAGES } from "@/lib/sitePages";
import { threatWatchEnabled } from "@/lib/threatWatch/config";
import { listPublicAdvisories, publicAdvisoriesEnabled } from "@/lib/threatWatch/publicAdvisories";
import { allVulnLinks, autoListEnabled, reviewedByCve, vulnSlug } from "@/lib/threatWatch/publicVulns";

// No sitemap existed before this — a real gap for a marketing site trying
// to rank. Static marketing pages + every published blog post (blog/page.tsx
// already queries blog_posts the same way, server-side, with the same
// status/published_at filter — kept in sync with that query rather than a
// looser one, so the sitemap never lists a post that 404s).
const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";

// Rendered on every request. The old hourly cache (revalidate = 3600) was
// never refreshed on Azure Static Web Apps, only replaced by the next deploy,
// so the feed (and this sitemap) sat on 20 November 2026 for weeks while briefs kept publishing.
export const dynamic = "force-dynamic";

export default async function sitemap(): Promise<MetadataRoute.Sitemap> {
  // /threat-watch 404s while Threat Watch is off.
  const pages = threatWatchEnabled() ? [...SITE_PAGES, { path: "/threat-watch", changeFrequency: "monthly" as const, priority: 0.8 }] : SITE_PAGES;
  const staticEntries: MetadataRoute.Sitemap = pages.map((p) => ({
    url: `${SITE_URL}${p.path}`,
    changeFrequency: p.changeFrequency,
    priority: p.priority,
  }));

  const { data: posts } = await supabase
    .from("blog_posts")
    .select("slug, published_at")
    .eq("status", "published")
    .not("published_at", "is", null)
    .order("published_at", { ascending: false });

  const postEntries: MetadataRoute.Sitemap = (posts ?? []).map((post) => ({
    url: `${SITE_URL}/blog/${post.slug}`,
    lastModified: post.published_at ?? undefined,
    changeFrequency: "yearly",
    priority: 0.5,
  }));

  return [...staticEntries, ...postEntries, ...(await advisoryEntries())];
}

// Public threat advisories (docs/superpowers/specs/2026-12-19-public-threat-advisories-design.md):
// the list and every published and retired advisory, only while the pages are on. They're read through
// the service role, which RLS needs for threats; blog posts keep the anon client above.
async function advisoryEntries(): Promise<MetadataRoute.Sitemap> {
  if (!(await publicAdvisoriesEnabled(supabaseAdmin))) return [];
  const result = await listPublicAdvisories(supabaseAdmin);
  if (!result.ok) return [];
  // Automatic entries, except where our own advisory has taken over the address.
  const vulns = (await autoListEnabled(supabaseAdmin)) ? await allVulnLinks(supabaseAdmin) : null;
  const reviewed = reviewedByCve(result.value);
  const cvePages = vulns?.ok ? vulns.value.filter((e) => !reviewed.has(e.cveId)) : [];
  return [
    { url: `${SITE_URL}/threats`, changeFrequency: "daily", priority: 0.7 },
    ...result.value.map((a) => ({
      url: `${SITE_URL}/threats/${a.slug}`,
      lastModified: a.versionPublishedAt,
      changeFrequency: "weekly" as const,
      priority: a.status === "published" ? 0.6 : 0.3,
    })),
    ...cvePages.map((e) => ({
      url: `${SITE_URL}/threats/${vulnSlug(e.cveId)}`,
      lastModified: e.date,
      changeFrequency: "yearly" as const,
      priority: 0.3,
    })),
  ];
}
