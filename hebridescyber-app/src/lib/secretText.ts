// Spots a password, key or token typed or pasted into ordinary writing. Narrower
// than redactEvidenceText (findingEvidence.ts), which is for files and hides
// every "name: value" line: this has to leave normal sentences alone. A safety
// net, not a guarantee: a password that looks like a plain word gets through.
const VALUE = String.raw`(?=[^\s"']*\d)[^\s"',;]{6,}`;
const PATTERNS: RegExp[] = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  /\b[a-z][a-z0-9+.-]*:\/\/[^\s:/@]+:[^\s@/]+@/gi,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|glpat-[\w-]{16,}|sk[-_][\w-]{16,}|rk_live_\w{16,}|xox[abeprs]-[\w-]{10,}|AIza[\w-]{30,})/g,
  /\bBearer\s+[A-Za-z0-9._~+/-]{16,}=*/gi,
  new RegExp(String.raw`\b(?:pass(?:word|wd|phrase|code)?|pwd|secret|(?:api|access|secret)[ _-]?(?:key|token)|token)["']?\s*(?:[:=]|\bis\b)\s*["']?${VALUE}`, "gi"),
];

export function holdsSecret(...texts: Array<string | null | undefined>): boolean {
  return texts.some((t) => t != null && PATTERNS.some((p) => t.search(p) !== -1));
}

/** The text with anything that looks like a secret taken out. */
export function hideSecrets(text: string): string {
  return PATTERNS.reduce((out, p) => out.replace(p, "[hidden: looks like a secret]"), text);
}

export const HOLDS_SECRET = 'That looks like it has a password, key or token in it. Save it under "Passwords and keys", and describe it here without the value.';
