// The lesson a template must carry (design §6.7): the two or three clues
// staff should have spotted, shown on the lesson page after a click. Pure.

export const MIN_CLUES = 1;
export const MAX_CLUES = 5;
export const MIN_CLUE_LENGTH = 10;
export const MAX_CLUE_LENGTH = 300;

/** Suggestions an author can pick from, written in plain, supportive English. */
export const CLUE_SUGGESTIONS: readonly string[] = [
  "The sender's address doesn't match the organisation it claims to be from.",
  "It asks you to act quickly, or something bad will happen.",
  "The greeting is generic rather than using your name.",
  "The link text says one thing, but hovering over it shows a different address.",
  "It asks you to sign in to see a document you weren't expecting.",
  "It's about a delivery, invoice or payment you don't recognise.",
  "It says your password is about to expire and asks you to sign in from the email.",
  "The tone or wording is slightly different from how this person normally writes.",
  "It came from outside the organisation but looks like internal mail.",
  "It asks you to keep it quiet or not to check with anyone else.",
];

/** Trimmed, deduplicated clues with the blanks dropped. */
export function normaliseClues(clues: readonly unknown[]): string[] {
  const out: string[] = [];
  for (const c of clues) {
    if (typeof c !== "string") continue;
    const t = c.replace(/\s+/g, " ").trim();
    if (t && !out.some((o) => o.toLowerCase() === t.toLowerCase())) out.push(t);
  }
  return out;
}

/** Problems with a lesson, as messages for the author; empty when it's fine. */
export function lessonProblems(clues: readonly string[]): string[] {
  const problems: string[] = [];
  if (clues.length < MIN_CLUES) problems.push("Add at least one clue staff should have spotted. Two or three works best.");
  if (clues.length > MAX_CLUES) problems.push(`Keep the lesson to ${MAX_CLUES} clues or fewer, so it stays short.`);
  clues.forEach((c, i) => {
    if (c.length < MIN_CLUE_LENGTH) problems.push(`Clue ${i + 1} is too short to explain anything. Say what to look for.`);
    if (c.length > MAX_CLUE_LENGTH) problems.push(`Clue ${i + 1} is longer than ${MAX_CLUE_LENGTH} characters.`);
    if (/<|>|\{\{|\}\}/.test(c)) problems.push(`Clue ${i + 1} can't contain HTML or merge fields.`);
  });
  return problems;
}

/** The lesson page's supportive opening. Never "you failed". */
export const LESSON_INTRO =
  "This was a practice email, sent by your organisation to help everyone get better at spotting phishing. Nothing has gone wrong and nothing was collected. Here's what to look out for next time.";

export const REPORTED_INTRO =
  "This was a practice email, and you reported it. Well spotted: reporting is exactly the right thing to do, and it's what helps keep everyone safe.";
