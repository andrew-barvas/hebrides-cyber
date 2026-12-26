// Every check a simulation template goes through on save (design §6.7). Pure.
//
// The sanitised body and the results are both stored: the results in
// phishing_templates.check_results, so the editor and the reviewer see the
// same reasons, and approval is refused while anything is blocking.
import { BRAND_IMPERSONATION_ALLOWED } from "./config";
import { checkTemplateBrands, describeBrandMatch, type BrandMatch } from "./brandCheck";
import { lessonProblems, normaliseClues } from "./lesson";
import { MERGE_FIELDS, scanMergeFields } from "./mergeFields";
import { describeRemovals, htmlToText, LINK_FIELD, sanitiseTemplateHtml, type RemovalKind } from "./sanitise";
import { validateSenderLocalPart } from "./sender";

export const MAX_BODY_INPUT = 100_000;

export type TemplateInput = {
  name: string;
  subject: string;
  senderName: string;
  senderLocalPart: string;
  bodyHtml: string;
  lessonClues: readonly unknown[];
};

export type CheckResults = {
  version: 1;
  checked_at: string;
  removed: Partial<Record<RemovalKind, number>>;
  links: number;
  merge_fields: { used: string[]; unknown: string[] };
  brands: BrandMatch[];
  /** Messages that stop approval. Empty means the template can be approved. */
  blocking: string[];
  /** Things the author should know that don't stop approval. */
  notes: string[];
  passed: boolean;
};

export type CheckedTemplate = {
  bodyHtml: string;
  bodyText: string;
  lessonClues: string[];
  senderLocalPart: string;
  results: CheckResults;
};

const TRAILING = new Set(".,;:!?'\"");

/** Drops punctuation that follows an address in a sentence. A loop, because the regex form is slow on long runs. */
function trimPunctuation(url: string): string {
  let end = url.length;
  while (end > 0 && TRAILING.has(url[end - 1])) end--;
  return url.slice(0, end);
}

/** Web addresses typed as text: email apps turn them into live links that would bypass our tracked link. */
export function findBareUrls(text: string): string[] {
  const withoutField = text.split(LINK_FIELD).join(" ");
  // A bare name is only tried from its first label: from every label, long dotted text takes minutes.
  const found = withoutField.match(
    /\b(?:https?:\/\/|www\.)[^\s<>()]+|(?<![a-z0-9-]\.?)[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:com|net|org|co\.uk|org\.uk|uk|io|info|biz|xyz|online|site|app|me|ly|link|click|top|ru|cn)\b(?:\/[^\s<>()]*)?/gi,
  );
  return [...new Set((found ?? []).map(trimPunctuation))].slice(0, 10);
}

export function checkTemplate(
  input: TemplateInput,
  opts: { hostedImageBase?: string | null; companyName?: string | null; now?: Date } = {},
): CheckedTemplate {
  const blocking: string[] = [];
  const notes: string[] = [];
  const raw = input.bodyHtml.length > MAX_BODY_INPUT ? input.bodyHtml.slice(0, MAX_BODY_INPUT) : input.bodyHtml;
  if (input.bodyHtml.length > MAX_BODY_INPUT) blocking.push("The email body is too long. Keep it under 100,000 characters.");

  const sanitised = sanitiseTemplateHtml(raw, { hostedImageBase: opts.hostedImageBase });
  const bodyText = htmlToText(sanitised.html);
  const removedList = describeRemovals(sanitised.removed);
  if (removedList.length) notes.push(`We removed ${removedList.join(", ")} from the body. Only simple formatting is kept.`);

  const senderLocalPart = input.senderLocalPart.trim().toLowerCase();
  const senderProblem = validateSenderLocalPart(senderLocalPart);
  if (senderProblem) blocking.push(senderProblem);

  // Merge fields: the body (HTML and its text), the subject and the sender name.
  const bodyScan = scanMergeFields(sanitised.html);
  const subjectScan = scanMergeFields(input.subject);
  const senderScan = scanMergeFields(input.senderName);
  const unknown = [...new Set([...bodyScan.unknown, ...subjectScan.unknown, ...senderScan.unknown])];
  if (unknown.length) {
    blocking.push(`These merge fields aren't available: ${unknown.map((u) => `{{${u}}}`).join(", ")}. Use only ${MERGE_FIELDS.map((f) => `{{${f}}}`).join(", ")}.`);
  }
  if (bodyScan.strayBraces || subjectScan.strayBraces) blocking.push("There's a stray {{ or }}. Merge fields look like {{first_name}}.");
  if (subjectScan.used.includes("link")) blocking.push("The subject can't contain the link.");
  if (senderScan.used.length) blocking.push("The sender name can't contain merge fields.");

  // Rewritten anchors plus any {{link}} written as text.
  const links = (sanitised.html.match(/\{\{\s*link\s*\}\}/gi) ?? []).length;
  if (links === 0) blocking.push("Add at least one link, so the lesson page can be reached. Every link goes to our lesson page.");
  else if (sanitised.linksRewritten > 0) notes.push("Every link in the email goes to our lesson page, whatever address you typed for it.");

  const bareUrls = findBareUrls(`${bodyText}\n${input.subject}`);
  if (bareUrls.length) {
    blocking.push(`Remove the web addresses typed as text (${bareUrls.join(", ")}). Email apps turn them into live links. Use a link instead, which goes to our lesson page.`);
  }

  const clues = normaliseClues(input.lessonClues);
  blocking.push(...lessonProblems(clues));

  const brands = checkTemplateBrands({
    subject: input.subject,
    senderName: input.senderName,
    senderLocalPart,
    bodyText,
    companyName: opts.companyName,
  });
  if (brands.length && !BRAND_IMPERSONATION_ALLOWED) blocking.push(...brands.map(describeBrandMatch));

  return {
    bodyHtml: sanitised.html,
    bodyText,
    lessonClues: clues,
    senderLocalPart,
    results: {
      version: 1,
      checked_at: (opts.now ?? new Date()).toISOString(),
      removed: sanitised.removed,
      links,
      merge_fields: { used: [...new Set([...bodyScan.used, ...subjectScan.used])], unknown },
      brands,
      blocking,
      notes,
      passed: blocking.length === 0,
    },
  };
}

/** Reads stored check results defensively (older or hand-edited rows). */
export function checksPassed(results: unknown): boolean {
  return Boolean(results && typeof results === "object" && (results as { passed?: unknown }).passed === true);
}
