// Generates and publishes the daily cyber security blog post
// (src/lib/newsletter.ts's generateDailyBlogPost) directly against Supabase,
// run by .github/workflows/daily-blog.yml as a plain script — not, as it
// used to be, a curl POST to a Next.js API route on Azure Static Web Apps.
//
// That HTTP round-trip was the bug: a real production run
// (github.com/andrew-barvas/hebrides-cyber/actions/runs/32561015093) came
// back "Backend call failure" after 46s — Azure SWA's own proxy error text
// for when its Free-tier managed Functions layer kills a request, the exact
// signature already diagnosed once this session for run-scan.ts (see that
// file's header) and fixed there by moving off synchronous HTTP execution
// entirely. The external fetches this route makes (KEV/NVD/RSS) measured
// well under a second locally, so the likely culprits are cold start plus
// collectRecentScanStats's unbounded scan_results query, both of which
// disappear once nothing has to survive Azure's request/response cycle at
// all — this script talks to Supabase directly, the same way
// run-queued-scan-jobs.ts does for the exact same reason.
//
// src/pages/api/generate-daily-blog.ts (and its weekly sibling,
// generate-newsletter.ts) are deleted, not just superseded — nothing else
// in the app called them, and an HTTP entry point that's known to hit this
// ceiling isn't worth keeping around as a trap for the next person to
// accidentally invoke.
//
// One brief per day. The workflow fires several times a day because GitHub
// runs scheduled workflows late or not at all (1 December 2026 got no run;
// 11 December's ran after midnight, was labelled the 12th and was then
// overwritten by the real 12th). So the first run that finds no published
// brief for the day writes one, and every later run that day does nothing.
//
// BRIEF_DATE=YYYY-MM-DD catches up a missed day (up to MAX_CATCH_UP_DAYS
// back): sources are read as they stood at the end of that day, the post is
// dated 07:00 UTC that day, and it opens by saying it was written later.
// BRIEF_FORCE=true replaces a brief that is already published.
//
// Run locally with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... npx tsx src/scripts/generate-daily-blog.ts

import { createScriptSupabase } from "../lib/scriptSupabase";
import { dailyBriefSlug, generateDailyBlogPost, resolveBriefDate } from "../lib/newsletter";

async function main() {
  const supabaseAdmin = createScriptSupabase();
  const { date, catchUp } = resolveBriefDate(process.env.BRIEF_DATE, new Date());
  const force = process.env.BRIEF_FORCE === "true";

  const { data: existing, error: lookupError } = await supabaseAdmin
    .from("blog_posts")
    .select("slug")
    .eq("slug", dailyBriefSlug(date))
    .eq("status", "published")
    .maybeSingle();
  if (lookupError) {
    console.error(`Couldn't check for an existing brief for ${date}:`, lookupError.message);
    process.exit(1);
  }
  if (existing && !force) {
    console.log(`A brief for ${date} is already published (${existing.slug}); nothing to do.`);
    return;
  }

  const post = await generateDailyBlogPost(supabaseAdmin, { date, catchUp });

  const { error } = await supabaseAdmin.from("blog_posts").upsert(
    {
      slug: post.slug,
      title: post.title,
      excerpt: post.excerpt,
      body: post.body,
      // Both status and published_at are required to be publicly visible —
      // sql/migrations/002_improvements.sql's RLS policy is
      // `status = 'published' and published_at is not null`. status
      // defaults to 'draft', so omitting this silently published nothing
      // (the row existed but no anon reader could ever see it) — the same
      // gap the original API route already fixed once, kept here.
      status: "published",
      published_at: catchUp ? `${date}T07:00:00.000Z` : new Date().toISOString(),
    },
    { onConflict: "slug" }
  );

  if (error) {
    console.error(`Failed to publish daily blog post "${post.slug}":`, error.message);
    process.exit(1);
  }

  console.log(`Published daily blog post: ${post.slug} — "${post.title}"`);
}

main().catch((err) => {
  console.error("generate-daily-blog failed:", err);
  process.exit(1);
});
