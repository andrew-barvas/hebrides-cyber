// The brief opens with the same paragraph it uses as its summary. The blog
// list and search results need the summary; the post itself would show it twice.

/** Letters and digits only: the body carries markdown and escapes the summary doesn't. */
const words = (s: string): string =>
  s
    .replace(/&(?:amp|lt|gt|quot|#39);/g, "")
    .replace(/[^\p{L}\p{N}]+/gu, " ")
    .trim()
    .toLowerCase();

/** The summary to show above a post, or null when the post already says it. */
export function summaryToShow(excerpt: string | null, body: string): string | null {
  const summary = words(excerpt ?? "");
  if (!summary) return null;
  return body.split(/\r?\n\s*\r?\n/).some((paragraph) => words(paragraph) === summary) ? null : excerpt;
}
