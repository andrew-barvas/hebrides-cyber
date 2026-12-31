// How a blog post was made, in the words shown on it (CM-03). /how-we-write
// explains the same thing at length. Pure.

export type MadeBy = "template" | "ai";

/** The daily brief and weekly roundup (newsletter.ts). Nothing else uses these addresses. */
const GENERATED_SLUG = /^(cyber-brief|week-of)-\d{4}-\d{2}-\d{2}$/;

/** The line under a post's date, or null for one a person wrote. */
export function originLine(post: { slug: string; made_by?: string | null }): string | null {
  if (post.made_by === "ai") return "Drafted by AI from the sources it names, then checked and approved by a person.";
  if (post.made_by === "template") return "Put together automatically from the sources it names. No AI wrote it.";
  // From before we recorded it: true either way, and claims nothing about AI.
  if (GENERATED_SLUG.test(post.slug)) return "Put together automatically from the sources it names.";
  return null;
}
