// New titles and summaries for posts published before briefs were given real
// ones (briefWriting.ts). Works from the headlines each post already lists, so
// nothing is fetched and the post's text and address don't change. Run through
// src/scripts/retitle-blog-posts.ts.
import { briefTitle, leadParagraph, toStories, type Headline } from "./briefWriting";

export type StoredPost = { id: string; slug: string; title: string; excerpt: string | null; body: string | null };
export type Retitle = { id: string; slug: string; title: string; excerpt: string };

const AUTOMATIC_SLUG = /^(cyber-brief|week-of)-(\d{4}-\d{2}-\d{2})$/;
const OLD_TITLE = /^(?:Cyber Security Brief|This Week in Small Business Security|(Small Business Security Check-In)) — \d{4}-\d{2}-\d{2}$/;
const NEWS_LINE = /^- \*\*\[(.+)\]\(\S*\)\*\* \((.+?)\)(?: — |\s*$)/gm;
/** How many earlier titles of the same kind a new one has to differ from. */
const RECENT = 3;

const unescapeHtml = (s: string) =>
  s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#0?39;/g, "'").replace(/&amp;/g, "&");

export function planRetitles(posts: readonly StoredPost[]): Retitle[] {
  const dated = posts
    .map((post) => ({ post, match: AUTOMATIC_SLUG.exec(post.slug) }))
    .filter((p): p is { post: StoredPost; match: RegExpExecArray } => p.match !== null)
    .sort((a, b) => a.match[2].localeCompare(b.match[2]));

  const titles: Record<string, string[]> = { "cyber-brief": [], "week-of": [] };
  const plan: Retitle[] = [];
  for (const { post, match } of dated) {
    const [, kind, date] = match;
    const old = OLD_TITLE.exec(post.title);
    if (!old) {
      titles[kind].push(post.title);
      continue;
    }
    const headlines: Headline[] = [...(post.body ?? "").matchAll(NEWS_LINE)].map((m) => ({ title: unescapeHtml(m[1]), source: unescapeHtml(m[2]) }));
    const stories = toStories(headlines);
    const title = briefTitle(stories, { date, recent: titles[kind].slice(-RECENT), weekly: kind === "week-of", quiet: Boolean(old[1]) });
    titles[kind].push(title);
    plan.push({ id: post.id, slug: post.slug, title, excerpt: leadParagraph(stories) || (post.excerpt ?? "") });
  }
  return plan;
}
