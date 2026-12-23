// The last check before an AI-written blog post goes public (audit gap G-01,
// task CM-01). The daily brief and weekly newsletter are drafted by Azure
// OpenAI from customer scan stats plus public news, and used to be saved
// straight as `published`. publicFindingTitle (blogSafety.ts) filters the
// finding titles going in; this checks what comes out.
//
// Two steps, both on title, excerpt and body:
//   1. scrubBlogBody's existing rule for the "Most common issues" list:
//      lines that name a site, are about one site, or are noise are removed,
//      and "[Tool]" prefixes are taken off. These are fixed silently.
//   2. Every verified customer domain is looked for. A post that names
//      one, or a run where the domains can't be read, is saved as a draft and
//      the owner is emailed to review it in the admin blog editor. A missed
//      day's brief is a far smaller harm than a customer named in public.
import type { SupabaseClient } from "@supabase/supabase-js";
import { scrubBlogBody } from "./blogSafety";
import { escapeHtml, sendEmail } from "./email";

export type BlogPostDraft = { slug: string; title: string; excerpt: string; body: string };

export type GuardDecision = {
  post: BlogPostDraft;
  /** Why the post must not be published, or empty when it may be. */
  holdReasons: string[];
  /** Lines the scrub removed or renamed, for the log. */
  scrubbed: number;
};

const PAGE = 1000;
const SITE_URL = process.env.NEXT_PUBLIC_SITE_URL ?? "https://www.hebridescyber.co.uk";
/** Our own site isn't a customer, even though an account of ours has verified it: briefs link to it. */
const OWN_DOMAIN = new URL(SITE_URL).hostname.replace(/^www\./, "");

/**
 * Every verified customer domain (not our own), lower-cased and without a leading "www.",
 * or null when the table can't be read: the caller must then hold the post.
 */
export async function loadCustomerDomains(db: SupabaseClient): Promise<Set<string> | null> {
  const domains = new Set<string>();
  try {
    for (let from = 0; ; from += PAGE) {
      const { data, error } = await db
        .from("verifications")
        .select("domain")
        .not("verified_at", "is", null)
        .order("domain", { ascending: true })
        .range(from, from + PAGE - 1);
      if (error) return null;
      const rows = (data ?? []) as { domain: string | null }[];
      for (const row of rows) {
        const domain = row.domain?.trim().toLowerCase().replace(/^www\./, "");
        if (domain && domain !== OWN_DOMAIN) domains.add(domain);
      }
      if (rows.length < PAGE) return domains;
    }
  } catch {
    return null;
  }
}

const escapeRegExp = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/**
 * The customer domains a piece of text names. A match must stand on its own:
 * "acme.com" matches "acme.com", "www.acme.com" and "acme.com." at the end of a
 * sentence, never "notacme.com" or "acme.com.au".
 */
export function customerDomainsIn(text: string, domains: Set<string>): string[] {
  const lower = text.toLowerCase();
  const found: string[] = [];
  for (const domain of domains) {
    if (!lower.includes(domain)) continue;
    const pattern = new RegExp(`(?<![a-z0-9-])${escapeRegExp(domain)}(?![a-z0-9-]|\\.[a-z0-9])`);
    if (pattern.test(lower)) found.push(domain);
  }
  return found;
}

/** Pure: scrub the post, then decide whether it may be published. */
export function guardBlogPost(post: BlogPostDraft, domains: Set<string> | null): GuardDecision {
  const scrub = scrubBlogBody(post.body);
  const scrubbed = scrub.removedLines + scrub.renamedLines;
  const cleaned: BlogPostDraft = { ...post, body: scrub.body };

  if (domains === null) {
    return { post: cleaned, holdReasons: ["the list of customer domains couldn't be read, so the post couldn't be checked"], scrubbed };
  }

  const holdReasons: string[] = [];
  for (const field of ["title", "excerpt", "body"] as const) {
    const named = customerDomainsIn(cleaned[field], domains);
    if (named.length > 0) holdReasons.push(`the ${field} names a customer domain (${named.join(", ")})`);
  }
  return { post: cleaned, holdReasons, scrubbed };
}

/**
 * Saves the post: published (at publishedAt) when the guard passes, otherwise
 * as a draft, with an email to the owner. Returns whether it was published.
 */
export async function saveGuardedBlogPost(
  db: SupabaseClient,
  post: BlogPostDraft,
  publishedAt: string,
  label: string,
  send: typeof sendEmail = sendEmail,
): Promise<{ ok: true; published: boolean; decision: GuardDecision } | { ok: false; error: string }> {
  const decision = guardBlogPost(post, await loadCustomerDomains(db));
  const published = decision.holdReasons.length === 0;

  const { error } = await db.from("blog_posts").upsert(
    {
      ...decision.post,
      // Both status and published_at are needed to be publicly visible
      // (migration 002's RLS policy: status = 'published' and published_at
      // is not null). A held post gets neither.
      status: published ? "published" : "draft",
      published_at: published ? publishedAt : null,
    },
    { onConflict: "slug" },
  );
  if (error) return { ok: false, error: error.message };

  if (!published) {
    const reasons = decision.holdReasons.map((r) => `<li>${escapeHtml(r)}</li>`).join("");
    const result = await send({
      to: process.env.ALERT_EMAIL ?? "hello@hebridescyber.co.uk",
      subject: `Held for review: ${label} "${post.title}"`,
      html:
        `<p>The ${escapeHtml(label)} was saved as a draft, not published, because:</p><ul>${reasons}</ul>` +
        `<p>Edit or delete it in the admin blog editor (${escapeHtml(SITE_URL)}/admin), slug <code>${escapeHtml(post.slug)}</code>, then publish it by hand if it's safe.</p>`,
    });
    if (!result.ok) console.error(`Couldn't email the hold notice for "${post.slug}": ${result.error ?? "unknown error"}`);
  }
  return { ok: true, published, decision };
}
