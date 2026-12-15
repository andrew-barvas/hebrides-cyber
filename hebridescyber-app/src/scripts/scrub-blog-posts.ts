// Cleans the blog posts already published: removes "most common issues" lines
// that name a customer's site or are scanner noise, takes tool names off the
// rest, and removes the developer note the templated posts used to end with
// (src/lib/blogSafety.ts). Run by .github/workflows/blog-cleanup.yml; dry run
// first to see what would change.
//
// The log gives counts per post, never the removed text, because Actions logs
// on this repository are public and the removed lines are the ones that named
// customers' sites.
//
//   npx tsx src/scripts/scrub-blog-posts.ts [--dry-run]

import { createScriptSupabase } from "../lib/scriptSupabase";
import { scrubBlogBody } from "../lib/blogSafety";

async function main() {
  const dryRun = process.argv.includes("--dry-run");
  const supabase = createScriptSupabase();

  const { data, error } = await supabase.from("blog_posts").select("id, slug, body").order("slug");
  if (error) {
    console.error("Couldn't read blog posts:", error.message);
    process.exit(1);
  }

  let changed = 0;
  let failed = 0;
  for (const post of (data ?? []) as Array<{ id: string; slug: string; body: string | null }>) {
    if (!post.body) continue;
    const result = scrubBlogBody(post.body);
    if (result.body === post.body) continue;
    changed++;
    const parts = [
      result.removedLines ? `${result.removedLines} issue line(s) removed` : "",
      result.renamedLines ? `${result.renamedLines} tool name(s) taken off` : "",
      result.removedDevNote ? "developer note removed" : "",
    ].filter(Boolean);
    console.log(`${post.slug}: ${parts.join(", ")}`);
    if (dryRun) continue;
    const { error: updateError } = await supabase.from("blog_posts").update({ body: result.body }).eq("id", post.id);
    if (updateError) {
      failed++;
      console.error(`  failed to save ${post.slug}:`, updateError.message);
    }
  }

  console.log(
    `${dryRun ? "Dry run: would change" : "Changed"} ${changed - failed} of ${data?.length ?? 0} posts` +
      (failed ? `; ${failed} failed to save.` : ".")
  );
  if (failed) process.exit(1);
}

main().catch((err) => {
  console.error("scrub-blog-posts failed:", err);
  process.exit(1);
});
