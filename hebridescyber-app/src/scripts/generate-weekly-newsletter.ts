// Generates and publishes the weekly cyber security newsletter
// (src/lib/newsletter.ts's generateWeeklyNewsletterPost) directly against
// Supabase, run by .github/workflows/weekly-newsletter.yml as a plain
// script. See src/scripts/generate-daily-blog.ts's header for why this
// moved off a curl POST to an Azure-hosted API route — same real production
// failure mode, same fix, applied to both posts since they share the exact
// same shape of risk (external fetches + an unbounded scan_results query,
// both now running in a GitHub Actions runner instead of behind Azure SWA's
// Free-tier Functions proxy).
//
// Saved through saveGuardedBlogPost (src/lib/blogPublishGuard.ts): a post
// that the AI wrote, or that names a verified customer domain, is held as a draft and the owner is
// emailed, instead of going public.
//
// Run locally with:
//   SUPABASE_URL=... SUPABASE_SERVICE_ROLE_KEY=... npx tsx src/scripts/generate-weekly-newsletter.ts

import { createScriptSupabase } from "../lib/scriptSupabase";
import { saveGuardedBlogPost } from "../lib/blogPublishGuard";
import { generateWeeklyNewsletterPost } from "../lib/newsletter";

async function main() {
  const supabaseAdmin = createScriptSupabase();

  const post = await generateWeeklyNewsletterPost(supabaseAdmin);

  const saved = await saveGuardedBlogPost(supabaseAdmin, post, new Date().toISOString(), "weekly newsletter");
  if (!saved.ok) {
    console.error(`Failed to save weekly newsletter "${post.slug}":`, saved.error);
    process.exit(1);
  }
  if (saved.decision.scrubbed > 0) console.log(`Scrubbed ${saved.decision.scrubbed} issue line(s) from "${post.slug}".`);
  if (!saved.published) {
    console.warn(`Held weekly newsletter "${post.slug}" as a draft: ${saved.decision.holdReasons.join("; ")}`);
    return;
  }

  console.log(`Published weekly newsletter: ${post.slug} — "${post.title}"`);
}

main().catch((err) => {
  console.error("generate-weekly-newsletter failed:", err);
  process.exit(1);
});
