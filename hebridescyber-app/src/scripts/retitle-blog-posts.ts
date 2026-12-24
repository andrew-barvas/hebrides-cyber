// Gives the automatic posts already published a title and summary that say what
// they are about (src/lib/blogRetitle.ts), in place of "Cyber Security Brief —
// <date>". Addresses and text stay the same, titles written by hand are left
// alone, and a second run changes nothing. Run by
// .github/workflows/blog-cleanup.yml; dry run first to see the new titles.
//
// A title or summary that would name a verified customer's domain is skipped,
// and if those domains can't be read nothing is changed: the rule new posts
// are held to (src/lib/blogPublishGuard.ts).
//
//   npx tsx src/scripts/retitle-blog-posts.ts [--dry-run]

import { customerDomainsIn, loadCustomerDomains } from "../lib/blogPublishGuard";
import { planRetitles, type StoredPost } from "../lib/blogRetitle";
import { createScriptSupabase } from "../lib/scriptSupabase";

async function main() {
  const dryRun = process.argv.includes("--dry-run");
  const supabase = createScriptSupabase();

  const domains = await loadCustomerDomains(supabase);
  if (!domains) {
    console.error("Couldn't read the customer domains to check against; nothing changed.");
    process.exit(1);
  }
  const { data, error } = await supabase.from("blog_posts").select("id, slug, title, excerpt, body").eq("status", "published").order("slug");
  if (error) {
    console.error("Couldn't read blog posts:", error.message);
    process.exit(1);
  }

  let changed = 0;
  let skipped = 0;
  let failed = 0;
  for (const { id, slug, title, excerpt } of planRetitles((data ?? []) as StoredPost[])) {
    if (customerDomainsIn(`${title}\n${excerpt}`, domains).length > 0) {
      skipped++;
      console.warn(`${slug}: skipped, it would name a customer`);
      continue;
    }
    console.log(`${slug}: ${title}`);
    if (!dryRun) {
      const { error: updateError } = await supabase.from("blog_posts").update({ title, excerpt }).eq("id", id);
      if (updateError) {
        failed++;
        console.error(`  failed to save ${slug}:`, updateError.message);
        continue;
      }
    }
    changed++;
  }

  console.log(`${dryRun ? "Dry run: would retitle" : "Retitled"} ${changed} of ${data?.length ?? 0} posts; ${skipped} skipped, ${failed} failed.`);
  if (failed) process.exit(1);
}

main().catch((err) => {
  console.error("retitle-blog-posts failed:", err);
  process.exit(1);
});
