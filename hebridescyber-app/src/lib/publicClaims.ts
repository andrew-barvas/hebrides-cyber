// Claims a public page may not make without someone deciding it is true
// (publicClaims.test.ts reads every public page and the components they use).
//
// A phrase below fails the build unless the exact wording around it is in
// ALLOWED_WORDING. Most allowed entries are denials ("not a penetration test").
// Add one only when the sentence is true today, and say why it is.

export type ClaimRule = { id: string; pattern: RegExp; why: string };

export const CLAIM_RULES: readonly ClaimRule[] = [
  { id: "penetration-testing", pattern: /penetration[- ]test|\bpen[- ]?test(?:s|er|ers|ing)?\b(?!\s*[:}])/gi, why: "Penetration testing isn't on sale: it waits for insurance and the engagement contract (OT-13)." },
  { id: "customers", pattern: /trusted by|testimonials?\b|our (?:happy |existing )?customers (?:say|love|include)|join \d[\d,]* /gi, why: "No customer names, quotes or counts until they are real and agreed." },
  { id: "guarantee", pattern: /guarantee|unhackable|(?:completely|fully|totally|100%) (?:secure|protected|safe)\b/gi, why: "Nobody can promise that a site is secure, or that every flaw is found." },
  { id: "certification", pattern: /\b(?:certified|accredited|CREST|CHECK[- ](?:approved|scheme)|SOC 2 (?:compliant|attested))\b/g, why: "We hold no certification or accreditation." },
  { id: "ce-plus", pattern: /(?:CE\+|Cyber Essentials Plus) (?:assessment|audit|certification)/gi, why: "Only an accredited certification body can assess Cyber Essentials Plus." },
  { id: "round-the-clock", pattern: /24\/7|24x7|round[- ]the[- ]clock/gi, why: "Nobody watches out of hours. Checks run on a schedule." },
  { id: "full-scan", pattern: /\bfull scans?\b/gi, why: "The free scan leaves out the deeper checks that scheduled scans can run, so it isn't full." },
];

/** Wording checked by a person, per file. The text between tags, with spaces collapsed. */
export const ALLOWED_WORDING: Record<string, readonly string[]> = {
  // The attackers' tools, not our service.
  "src/app/ai-threats/page.tsx": [
    "The tools run 24/7, targeting",
  ],
  "src/app/how-scoring-works/page.tsx": [
    "It isn't a certificate, an audit or a penetration test.",
  ],
  // Denials, and a table comparing Lookout with a penetration test bought elsewhere.
  "src/app/lookout/page.tsx": [
    "Not a penetration test. From £149 a month.",
    "Is this a penetration test?",
    "No. A penetration test tries to break in.",
    "If you need a hands-on penetration test for a contract or regulator, ask us",
    "Not a penetration test. We test what is visible",
    "Scanner, Lookout or a penetration test?",
    "book a penetration test only when a contract or insurer asks",
    "Scanner, Lookout and penetration testing compared",
    ">Penetration test</th>",
    "CI/CD hardening workshop (£300). Not a penetration test.",
    "not a guaranteed response time",
    "Mapped to, never certified by.",
    "Does it make me Cyber Essentials certified?",
    "Certification is done by an accredited certification body.",
    "Do you watch my systems around the clock?",
    "not 24/7 monitoring or incident response",
  ],
  "src/app/lookout/sample/page.tsx": [
    "not a certification or a penetration test.",
  ],
  "src/app/page.tsx": [
    "Is this a penetration test?",
    "asks for a penetration test, this won't meet that requirement.",
    "Will it make me Cyber Essentials certified?",
    "An accredited certification body does the certifying.",
  ],
  // Legal text, which changes only with the owner's say-so.
  "src/app/privacy/page.tsx": [
    "penetration testing advisory, and CI/CD hardening services",
    "no system is completely secure",
  ],
  "src/app/profile/[slug]/page.tsx": [
    "is not a certification or a penetration test.",
  ],
  "src/app/scanner/page.tsx": [
    "Is this a penetration test?",
    "No. A penetration test is a person trying to break in",
    "rather than a guarantee.",
  ],
  "src/app/services/page.tsx": [
    "Not a penetration test: it never tries to break in.",
  ],
  // Legal text, which changes only with the owner's say-so.
  "src/app/terms/page.tsx": [
    "scanning, audit, and penetration-testing services.",
    "a one-off audit or penetration test, you",
    "Lookout is not a penetration test: no exploitation",
    "Manual penetration-test engagements and other add-ons",
    "It is not a guarantee that a target system is secure",
    "can never guarantee the discovery of every vulnerability",
    "Lookout is not 24/7 monitoring",
  ],
  "src/app/threat-watch/page.tsx": [
    "Is this round-the-clock monitoring?",
  ],
  "src/app/trust/page.tsx": [
    "not yet SOC 2 or ISO 27001 certified",
    "not SOC 2 attested and not ISO 27001 certified",
  ],
  "src/app/what-we-check/page.tsx": [
    "takes a person, not a scanner: a penetration tester",
    "guaranteed-nonexistent URL",
  ],
  // A customer's own scheduled scan, which is a full one.
  "src/components/RecheckFinding.tsx": ["A full scan of this site is queued.", '{by === "full" && " (full scan)"}'],
  "src/components/ScanReportView.tsx": ["rechecking it runs a full scan of the site."],
};

const flatten = (source: string) =>
  source
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/^\s*\/\/.*$/gm, " ")
    .replace(/&apos;|&rsquo;/g, "'")
    .replace(/\{" "\}/g, " ")
    .replace(/<\/?(?:strong|em|b|i)>/g, "")
    .replace(/\s+/g, " ");

export type ClaimProblem = { rule: string; found: string; why: string };

/** The phrases in a source file that nobody has allowed, with the words around them. */
export function unsupportedClaims(source: string, allowed: readonly string[] = []): ClaimProblem[] {
  let text = flatten(source);
  for (const wording of allowed) text = text.split(wording).join(" ");
  return CLAIM_RULES.flatMap((rule) =>
    [...text.matchAll(rule.pattern)].map((m) => ({
      rule: rule.id,
      found: text.slice(Math.max(0, m.index - 60), m.index + m[0].length + 40).trim(),
      why: rule.why,
    })),
  );
}

/** Allowed wording a file no longer contains, so the list can't quietly outgrow the site. */
export function staleWording(source: string, allowed: readonly string[]): string[] {
  const text = flatten(source);
  return allowed.filter((wording) => !text.includes(wording));
}
