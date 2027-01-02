// Maps findings to real compliance/framework references — Cyber Essentials
// (UK NCSC scheme, strong fit given this product's Hebrides/UK positioning),
// OWASP Top 10:2025, CIS Controls v8, ISO/IEC 27001:2022 (Annex A controls; the
// 2013 edition was withdrawn, with certificates to it ending on 31 October
// 2025, so its numbering must never come back), PCI DSS v4.0, the EU NIS2 Directive, and the EU
// Digital Operational Resilience Act (DORA), plus AICPA SOC 2 (Trust Services
// Criteria) and the HIPAA Security Rule — those two are derived from the
// hand-curated rows by a small crosswalk (see SOC2/HIPAA below) rather than
// mapped check by check. Additive enrichment only:
// applied as a final pass over an already-built Finding[] in
// summariseResults(), keyed by checkId, so no individual finding-push call
// site needs to know this module exists.
//
// DELIBERATELY NOT EXHAUSTIVE. A checkId with no entry here gets no
// complianceRefs — that means "not yet categorised," not "irrelevant," and
// is the honest choice over force-fitting every check into a framework it
// doesn't genuinely belong to (the same "never report what you can't
// evidence" discipline the rest of this scanner suite follows). Purely
// informational findings (tech-detected, subdomains-found, security.txt
// presence, console errors) are deliberately left unmapped — they aren't
// control failures a framework would cite.
//
// Matched on the checkId's BASE — the part before the first ":" — so a
// per-instance checkId like "webapp.vulnerable-js-lib:jquery" or
// "dependency-manifest.npm:lodash" still matches the rule keyed on
// "webapp.vulnerable-js-lib" / "dependency-manifest.npm". A checkId with no
// ":" is its own base.

import { SAST_RULE_CATEGORIES, type SastCategory } from "./sastCatalog";
import { WORKFLOW_SECURITY_IDENT_CATEGORIES, type WorkflowSecurityCategory } from "./workflowSecurityCatalog";

export type ComplianceFramework =
  | "cyber-essentials"
  | "owasp-top-10"
  | "cis-controls-v8"
  | "cis-m365"
  | "iso-27001"
  | "pci-dss"
  | "nis2"
  | "dora"
  | "soc2"
  | "hipaa";

export type ComplianceRef = {
  framework: ComplianceFramework;
  /** The specific control/category name within that framework. */
  control: string;
};

const CE_SECURE_CONFIG: ComplianceRef = { framework: "cyber-essentials", control: "Secure configuration" };
const CE_FIREWALLS: ComplianceRef = { framework: "cyber-essentials", control: "Firewalls and internet gateways" };
const CE_PATCHING: ComplianceRef = { framework: "cyber-essentials", control: "Security update management" };
const CE_ACCESS: ComplianceRef = { framework: "cyber-essentials", control: "User access control" };
const CE_MALWARE: ComplianceRef = { framework: "cyber-essentials", control: "Malware protection" };

const OWASP_ACCESS: ComplianceRef = { framework: "owasp-top-10", control: "A01:2025 – Broken Access Control" };
const OWASP_CRYPTO: ComplianceRef = { framework: "owasp-top-10", control: "A04:2025 – Cryptographic Failures" };
const OWASP_INJECTION: ComplianceRef = { framework: "owasp-top-10", control: "A05:2025 – Injection" };
const OWASP_CONFIG: ComplianceRef = { framework: "owasp-top-10", control: "A02:2025 – Security Misconfiguration" };
const OWASP_SUPPLY_CHAIN: ComplianceRef = { framework: "owasp-top-10", control: "A03:2025 – Software Supply Chain Failures" };
const OWASP_AUTH: ComplianceRef = { framework: "owasp-top-10", control: "A07:2025 – Authentication Failures" };
const OWASP_INTEGRITY: ComplianceRef = { framework: "owasp-top-10", control: "A08:2025 – Software or Data Integrity Failures" };

const CIS_3: ComplianceRef = { framework: "cis-controls-v8", control: "CIS Control 3 – Data Protection" };
const CIS_4: ComplianceRef = { framework: "cis-controls-v8", control: "CIS Control 4 – Secure Configuration of Enterprise Assets and Software" };
const CIS_7: ComplianceRef = { framework: "cis-controls-v8", control: "CIS Control 7 – Continuous Vulnerability Management" };
const CIS_9: ComplianceRef = { framework: "cis-controls-v8", control: "CIS Control 9 – Email and Web Browser Protections" };
const CIS_12: ComplianceRef = { framework: "cis-controls-v8", control: "CIS Control 12 – Network Infrastructure Management" };
const CIS_16: ComplianceRef = { framework: "cis-controls-v8", control: "CIS Control 16 – Application Software Security" };
const CIS_5: ComplianceRef = { framework: "cis-controls-v8", control: "CIS Control 5 – Account Management" };
const CIS_6: ComplianceRef = { framework: "cis-controls-v8", control: "CIS Control 6 – Access Control Management" };
const CIS_8: ComplianceRef = { framework: "cis-controls-v8", control: "CIS Control 8 – Audit Log Management" };

// CIS Microsoft 365 Foundations Benchmark. Cited by recommendation title, not
// number: the benchmark renumbered its Entra ID sections between v3 and v4,
// and the titles are what an assessor searches for.
const CIS365_MFA_ADMINS: ComplianceRef = { framework: "cis-m365", control: "Ensure multifactor authentication is enabled for all users in administrative roles" };
const CIS365_MFA_ALL: ComplianceRef = { framework: "cis-m365", control: "Ensure multifactor authentication is enabled for all users" };
const CIS365_LEGACY_AUTH: ComplianceRef = { framework: "cis-m365", control: "Enable Conditional Access policies to block legacy authentication" };
const CIS365_GLOBAL_ADMINS: ComplianceRef = { framework: "cis-m365", control: "Ensure that between two and four global admins are designated" };
const CIS365_FORWARDING: ComplianceRef = { framework: "cis-m365", control: "Ensure all forms of mail forwarding are blocked and/or disabled" };
const CIS365_GUEST_ACCESS: ComplianceRef = { framework: "cis-m365", control: "Ensure that guest user access is restricted" };
const CIS365_GUEST_INVITES: ComplianceRef = { framework: "cis-m365", control: "Ensure guest user invitations are limited to the Guest Inviter role" };
const CIS365_USER_CONSENT: ComplianceRef = { framework: "cis-m365", control: "Ensure user consent to apps accessing company data on their behalf is not allowed" };
// Added 2026-11-14 with the CISA SCuBA gap checks; titles as CIS Microsoft 365 Foundations words them.
const CIS365_APP_REGISTRATION: ComplianceRef = { framework: "cis-m365", control: "Ensure third party integrated applications are not allowed" };
const CIS365_PASSWORD_EXPIRY: ComplianceRef = { framework: "cis-m365", control: "Ensure the 'Password expiration policy' is set to 'Set passwords to never expire (recommended)'" };
const CIS365_CLOUD_ONLY_ADMINS: ComplianceRef = { framework: "cis-m365", control: "Ensure Administrative accounts are cloud-only" };
const CIS365_WEAK_AUTH_METHODS: ComplianceRef = { framework: "cis-m365", control: "Ensure weak authentication methods are disabled" };

// The rows below name an ISO topic; isoControls() turns it into the 2022 control
// that fits the rest of the row. "Operations" was one 2013 domain and is several
// 2022 controls: a missing patch, a weak setting and an injection flaw differ.
const ISO_ASSETS: ComplianceRef = { framework: "iso-27001", control: "A.5.9 – Inventory of information and other associated assets" };
const ISO_ACCESS: ComplianceRef = { framework: "iso-27001", control: "A.5.15 – Access control" };
const ISO_SIGN_IN: ComplianceRef = { framework: "iso-27001", control: "A.8.5 – Secure authentication" };
const ISO_CONFIG: ComplianceRef = { framework: "iso-27001", control: "A.8.9 – Configuration management" };
const ISO_PATCHING: ComplianceRef = { framework: "iso-27001", control: "A.8.8 – Management of technical vulnerabilities" };
const ISO_CODING: ComplianceRef = { framework: "iso-27001", control: "A.8.28 – Secure coding" };
const ISO_NETWORK: ComplianceRef = { framework: "iso-27001", control: "A.8.20 – Networks security" };
const ISO_LOGGING: ComplianceRef = { framework: "iso-27001", control: "A.8.15 – Logging" };
const ISO_CRYPTO: ComplianceRef = { framework: "iso-27001", control: "A.8.24 – Use of cryptography" };
const ISO_TRANSFER: ComplianceRef = { framework: "iso-27001", control: "A.5.14 – Information transfer" };
const ISO_PRIVACY: ComplianceRef = { framework: "iso-27001", control: "A.5.34 – Privacy and protection of PII" };
const ISO_OPERATIONS: ComplianceRef = { framework: "iso-27001", control: "topic: operations" };
const ISO_COMMUNICATIONS: ComplianceRef = { framework: "iso-27001", control: "topic: communications" };

/** The 2022 control(s) for a row's ISO topics. Every other reference passes through untouched. */
function isoControls(refs: ComplianceRef[]): ComplianceRef[] {
  const has = (...any: ComplianceRef[]) => any.some((r) => refs.includes(r));
  const operations = has(CE_PATCHING, OWASP_SUPPLY_CHAIN)
    ? ISO_PATCHING
    : has(OWASP_INJECTION)
      ? ISO_CODING
      : has(CE_FIREWALLS)
        ? ISO_NETWORK
        : has(CIS_8)
          ? ISO_LOGGING
          : ISO_CONFIG;
  const communications = has(CIS_9) ? ISO_TRANSFER : ISO_CRYPTO;
  return refs.flatMap((r) => {
    if (r === ISO_OPERATIONS) return [operations];
    if (r === ISO_COMMUNICATIONS) return [communications];
    // Proving who someone is has a control of its own, beside deciding what they may reach.
    if (r === ISO_ACCESS && has(OWASP_AUTH)) return [ISO_ACCESS, ISO_SIGN_IN];
    return [r];
  });
}

const PCI_REQ2: ComplianceRef = { framework: "pci-dss", control: "Requirement 2 – Apply Secure Configurations to All System Components" };
const PCI_REQ4: ComplianceRef = { framework: "pci-dss", control: "Requirement 4 – Protect Cardholder Data with Strong Cryptography During Transmission" };
const PCI_REQ6: ComplianceRef = { framework: "pci-dss", control: "Requirement 6 – Develop and Maintain Secure Systems and Software" };
const PCI_REQ8: ComplianceRef = { framework: "pci-dss", control: "Requirement 8 – Identify Users and Authenticate Access to System Components" };
// Sub-requirements, cited only where a check maps to one specifically (v4.0.1).
const PCI_6_4_3: ComplianceRef = { framework: "pci-dss", control: "Requirement 6.4.3 – Payment Page Scripts Are Inventoried, Authorised and Integrity-Assured" };
const PCI_11_6_1: ComplianceRef = { framework: "pci-dss", control: "Requirement 11.6.1 – Unauthorised Changes to Payment Pages Are Detected" };

const NIS2_ART21: ComplianceRef = { framework: "nis2", control: "Article 21 – Cybersecurity Risk-Management Measures" };

const DORA_ART9: ComplianceRef = { framework: "dora", control: "Article 9 – ICT Risk Protection and Prevention" };

// SOC 2 Trust Services Criteria (Security category, "common criteria") and the
// HIPAA Security Rule (45 CFR 164) technical/administrative safeguards.
const SOC2_CC6_1: ComplianceRef = { framework: "soc2", control: "CC6.1 – Logical Access Security" };
const SOC2_CC6_6: ComplianceRef = { framework: "soc2", control: "CC6.6 – Boundary Protection" };
const SOC2_CC6_7: ComplianceRef = { framework: "soc2", control: "CC6.7 – Protection of Data in Transmission" };
const SOC2_CC6_8: ComplianceRef = { framework: "soc2", control: "CC6.8 – Prevention of Malicious Software" };
const SOC2_CC7_1: ComplianceRef = { framework: "soc2", control: "CC7.1 – Detection of Vulnerabilities and Configuration Changes" };

const HIPAA_ACCESS: ComplianceRef = { framework: "hipaa", control: "§164.312(a)(1) – Access Control" };
const HIPAA_INTEGRITY: ComplianceRef = { framework: "hipaa", control: "§164.312(c)(1) – Integrity" };
const HIPAA_AUTH: ComplianceRef = { framework: "hipaa", control: "§164.312(d) – Person or Entity Authentication" };
const HIPAA_TRANSMISSION: ComplianceRef = { framework: "hipaa", control: "§164.312(e)(1) – Transmission Security" };
const HIPAA_EVALUATION: ComplianceRef = { framework: "hipaa", control: "§164.308(a)(8) – Evaluation (Periodic Technical Review)" };
const HIPAA_MALWARE: ComplianceRef = { framework: "hipaa", control: "§164.308(a)(5)(ii)(B) – Protection from Malicious Software" };

// Crosswalk: a check that a curated row already ties to one of the controls on
// the left (the same underlying objective) also evidences the SOC 2 / HIPAA
// controls on the right. Deliberately coarse, and listed here so a reviewer
// can disagree with one line instead of 150 rows. Anything the curated table
// leaves unmapped stays unmapped here too.
const CROSSWALK: Array<{ from: ComplianceRef[]; to: ComplianceRef[] }> = [
  // Protecting data in transit / cryptography (not the ISO communications topic alone: it also covers email authentication such as SPF, which is not transmission security).
  { from: [OWASP_CRYPTO, CIS_3, PCI_REQ4], to: [SOC2_CC6_7, HIPAA_TRANSMISSION] },
  // Who may reach what.
  { from: [OWASP_ACCESS, CE_ACCESS, ISO_ACCESS], to: [SOC2_CC6_1, HIPAA_ACCESS] },
  // Proving who the caller is.
  { from: [OWASP_AUTH, PCI_REQ8], to: [SOC2_CC6_1, HIPAA_AUTH] },
  // Configuration and vulnerability management (the scan itself is the periodic technical evaluation).
  { from: [OWASP_INJECTION, OWASP_CONFIG, OWASP_SUPPLY_CHAIN, CE_SECURE_CONFIG, CE_PATCHING, CIS_4, CIS_7, CIS_16, PCI_REQ6, ISO_OPERATIONS], to: [SOC2_CC7_1, HIPAA_EVALUATION] },
  // Integrity of code and data.
  { from: [OWASP_INTEGRITY, PCI_6_4_3, PCI_11_6_1], to: [SOC2_CC7_1, HIPAA_INTEGRITY] },
  // Network boundary.
  { from: [CE_FIREWALLS, CIS_12], to: [SOC2_CC6_6] },
  // Malware.
  { from: [CE_MALWARE], to: [SOC2_CC6_8, HIPAA_MALWARE] },
];

/** The curated refs plus whatever the crosswalk adds, de-duplicated and in a stable order. */
function withCrosswalk(refs: ComplianceRef[]): ComplianceRef[] {
  const out = [...refs];
  for (const { from, to } of CROSSWALK) {
    if (!refs.some((r) => from.includes(r))) continue;
    for (const add of to) if (!out.includes(add)) out.push(add);
  }
  return out;
}

// Static code analysis (src/worker/tools/sast.ts): one entry per rule
// ("sast.<rule-id>"), derived from the rule's weakness category so a new rule
// can't silently go uncategorised. Mapped per CWE: injection CWEs (89, 78,
// 94/95, 98) are injection; CWE-502 is integrity; CWE-601 is access control (as business-logic's
// open redirect); CWE-295 is authentication by the official CWE mapping and
// cryptography by that category's own text ("is the received server certificate
// ... validated?"); CWE-347 is cryptography; debug code (CWE-489) is configuration.
const SAST_INJECTION_REFS: ComplianceRef[] = [OWASP_INJECTION, CE_SECURE_CONFIG, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9];
const SAST_CATEGORY_REFS: Record<SastCategory, ComplianceRef[]> = {
  "sql-injection": SAST_INJECTION_REFS,
  "code-injection": SAST_INJECTION_REFS,
  "command-injection": SAST_INJECTION_REFS,
  "file-inclusion": SAST_INJECTION_REFS,
  deserialization: [OWASP_INTEGRITY, CE_SECURE_CONFIG, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "open-redirect": [CE_SECURE_CONFIG, OWASP_ACCESS, CIS_16, PCI_REQ6, ISO_OPERATIONS],
  "tls-verification": [OWASP_CRYPTO, OWASP_AUTH, CE_SECURE_CONFIG, CIS_3, CIS_16, PCI_REQ4, ISO_COMMUNICATIONS, NIS2_ART21],
  "debug-mode": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_4, CIS_16, PCI_REQ6, ISO_OPERATIONS],
  "jwt-verification": [OWASP_CRYPTO, OWASP_AUTH, CE_ACCESS, CIS_16, PCI_REQ8, ISO_ACCESS, NIS2_ART21],
};

// GitHub Actions workflow security (src/worker/tools/workflowSecurity.ts):
// one entry per zizmor audit ident ("workflow-security.<ident>"), derived
// from the ident's category so a new audit zizmor adds can't silently go
// uncategorised (workflowSecurityCategoryForIdent() falls back to "hygiene").
const WORKFLOW_SECURITY_CATEGORY_REFS: Record<WorkflowSecurityCategory, ComplianceRef[]> = {
  injection: [OWASP_INJECTION, CE_SECURE_CONFIG, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "dangerous-triggers": [OWASP_INTEGRITY, OWASP_CONFIG, CE_SECURE_CONFIG, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "excessive-permissions": [OWASP_ACCESS, OWASP_AUTH, CE_ACCESS, CIS_16, PCI_REQ8, ISO_ACCESS, NIS2_ART21],
  "supply-chain-integrity": [OWASP_INTEGRITY, OWASP_SUPPLY_CHAIN, CE_PATCHING, CIS_7, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "credential-exposure": [OWASP_CRYPTO, OWASP_AUTH, CE_ACCESS, CIS_16, PCI_REQ8, ISO_ACCESS],
  "unsound-logic": [OWASP_CONFIG, CE_SECURE_CONFIG, CIS_16, ISO_OPERATIONS],
  hygiene: [CE_SECURE_CONFIG, CIS_16],
};

const CURATED_MAP: Record<string, ComplianceRef[]> = {
  ...Object.fromEntries(Object.entries(SAST_RULE_CATEGORIES).map(([ruleId, category]) => [`sast.${ruleId}`, SAST_CATEGORY_REFS[category]])),
  ...Object.fromEntries(Object.entries(WORKFLOW_SECURITY_IDENT_CATEGORIES).map(([ident, category]) => [`workflow-security.${ident}`, WORKFLOW_SECURITY_CATEGORY_REFS[category]])),
  // --- JWT security (src/worker/tools/jwtAnalysis.ts) ---
  "jwt-analysis.none-algorithm": [OWASP_CRYPTO, OWASP_AUTH, CE_ACCESS, CIS_16, PCI_REQ8, ISO_ACCESS, NIS2_ART21],
  "jwt-analysis.weak-secret": [OWASP_CRYPTO, OWASP_AUTH, CE_ACCESS, CIS_16, PCI_REQ8, ISO_ACCESS, NIS2_ART21],
  "jwt-analysis.no-expiration": [OWASP_AUTH, CE_ACCESS, CIS_16, ISO_ACCESS],
  "jwt-analysis.sent-over-http": [CE_SECURE_CONFIG, OWASP_CRYPTO, CIS_3, PCI_REQ4, ISO_COMMUNICATIONS],
  "jwt-analysis.exposed-in-url": [CE_SECURE_CONFIG, OWASP_CRYPTO, CIS_16, ISO_ACCESS],
  // --- Known framework secrets (src/worker/tools/badsecrets.ts): a default
  // signing/encryption key is a default credential ---
  "badsecrets.known-secret": [CE_SECURE_CONFIG, OWASP_CRYPTO, OWASP_CONFIG, OWASP_AUTH, CIS_4, PCI_REQ2, ISO_ACCESS, NIS2_ART21],
  // --- TLS ---
  "tls.no-https": [CE_SECURE_CONFIG, OWASP_CRYPTO, CIS_3, PCI_REQ4, ISO_COMMUNICATIONS, NIS2_ART21, DORA_ART9],
  "tls.weak-protocol": [CE_SECURE_CONFIG, OWASP_CRYPTO, CIS_3, PCI_REQ4, ISO_COMMUNICATIONS, NIS2_ART21],
  "tls.cert-expiring": [CE_SECURE_CONFIG, OWASP_CRYPTO, PCI_REQ4, ISO_COMMUNICATIONS],
  "tls.self-signed": [CE_SECURE_CONFIG, OWASP_CRYPTO, PCI_REQ4, ISO_COMMUNICATIONS],
  "tls.cert-expired": [CE_SECURE_CONFIG, OWASP_CRYPTO, PCI_REQ4, ISO_COMMUNICATIONS],
  "tls.cert-name-mismatch": [CE_SECURE_CONFIG, OWASP_CRYPTO, PCI_REQ4, ISO_COMMUNICATIONS],
  "tls.cert-chain-incomplete": [CE_SECURE_CONFIG, OWASP_CRYPTO, PCI_REQ4, ISO_COMMUNICATIONS],
  "tls.cert-untrusted": [CE_SECURE_CONFIG, OWASP_CRYPTO, PCI_REQ4, ISO_COMMUNICATIONS],
  // Expired certificates on other hostnames: same controls as the main site.
  "subdomain-certs.expired": [CE_SECURE_CONFIG, OWASP_CRYPTO, PCI_REQ4, ISO_COMMUNICATIONS],
  "subdomain-certs.expiring": [OWASP_CRYPTO, ISO_COMMUNICATIONS],
  "tls.hsts-missing": [OWASP_CRYPTO, CIS_3, PCI_REQ4, ISO_COMMUNICATIONS],
  "tls.hsts-short": [OWASP_CRYPTO, CIS_3, PCI_REQ4, ISO_COMMUNICATIONS],

  // --- Headers ---
  "headers.missing-critical": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_4, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "headers.missing-recommended": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_4, PCI_REQ6, ISO_OPERATIONS],
  "headers.csp-absent": [OWASP_CONFIG, CIS_4, PCI_REQ6, ISO_OPERATIONS],
  "headers.csp-weak": [OWASP_CONFIG, CIS_4, PCI_REQ6, ISO_OPERATIONS],
  "headers.cors-wildcard": [OWASP_CONFIG, OWASP_ACCESS, CIS_4, PCI_REQ6, ISO_ACCESS],
  "headers.info-disclosure": [CE_SECURE_CONFIG, OWASP_CONFIG, ISO_OPERATIONS],
  "headers.smuggling-surface": [CE_SECURE_CONFIG, OWASP_CONFIG, OWASP_ACCESS, CIS_16, ISO_OPERATIONS],

  // --- Supabase / Firebase backend exposure: data readable without access control ---
  "backend-exposure.service-key": [OWASP_ACCESS, OWASP_CONFIG, CE_ACCESS, CIS_3, CIS_4, PCI_REQ8, ISO_ACCESS, NIS2_ART21],
  "backend-exposure.open-table": [OWASP_ACCESS, OWASP_CONFIG, CE_ACCESS, CIS_3, PCI_REQ6, ISO_ACCESS, NIS2_ART21],
  "backend-exposure.storage-bucket": [OWASP_ACCESS, OWASP_CONFIG, CE_ACCESS, CIS_3, ISO_ACCESS],
  "backend-exposure.firebase-rtdb": [OWASP_ACCESS, OWASP_CONFIG, CE_ACCESS, CIS_3, PCI_REQ6, ISO_ACCESS, NIS2_ART21],
  "backend-exposure.firebase-storage": [OWASP_ACCESS, OWASP_CONFIG, CE_ACCESS, CIS_3, ISO_ACCESS],
  "backend-exposure.firestore": [OWASP_ACCESS, OWASP_CONFIG, CE_ACCESS, CIS_3, PCI_REQ6, ISO_ACCESS, NIS2_ART21],
  // A secret shipped to the client is a cryptographic/secrets-management failure.
  "js-secrets.exposed-key": [OWASP_CRYPTO, OWASP_CONFIG, CE_SECURE_CONFIG, CIS_3, CIS_16, PCI_REQ8, ISO_ACCESS, NIS2_ART21, DORA_ART9],
  "js-secrets.exposed-endpoint": [OWASP_CONFIG, CE_SECURE_CONFIG, CIS_4, ISO_OPERATIONS],
  // An exposed source map leaks the original source: a secure-configuration /
  // information-disclosure gap, same family as the endpoint leak above.
  "js-secrets.exposed-sourcemap": [OWASP_CONFIG, CE_SECURE_CONFIG, CIS_4, ISO_OPERATIONS],

  // --- Site crawl (E-70): the same controls as the home-page checks they extend ---
  "crawl.header-gap": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_4, PCI_REQ6, ISO_OPERATIONS],
  "crawl.cookie-flags": [OWASP_CONFIG, CIS_4, PCI_REQ6, ISO_OPERATIONS],
  "crawl.mixed-content": [OWASP_CRYPTO, CIS_3, PCI_REQ4, ISO_COMMUNICATIONS],
  "crawl.insecure-form": [OWASP_CRYPTO, CIS_3, PCI_REQ4, ISO_COMMUNICATIONS],
  "crawl.error-disclosure": [CE_SECURE_CONFIG, OWASP_CONFIG, ISO_OPERATIONS],
  // --- Injected content (src/lib/scanners/injectedContent.ts) ---
  "malware.hidden-iframe": [CE_MALWARE, OWASP_INTEGRITY, CIS_9, CIS_7, NIS2_ART21],
  "malware.obfuscated-script": [CE_MALWARE, OWASP_INTEGRITY, CIS_9, CIS_7, NIS2_ART21],
  "malware.cryptominer": [CE_MALWARE, OWASP_INTEGRITY, CIS_9, CIS_7, NIS2_ART21],
  "malware.seo-spam": [CE_MALWARE, OWASP_INTEGRITY, CIS_7, NIS2_ART21],
  "malware.defacement": [CE_MALWARE, OWASP_INTEGRITY, CIS_7, NIS2_ART21],
  "crawl.missing-sri": [OWASP_INTEGRITY, CIS_16],
  "graphql.introspection": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_16, ISO_OPERATIONS],
  "graphql.suggestions": [OWASP_CONFIG, CIS_16],
  "graphql.ide": [CE_SECURE_CONFIG, OWASP_CONFIG, ISO_OPERATIONS],
  "ai-tools.no-sign-in": [CE_ACCESS, CE_SECURE_CONFIG, OWASP_ACCESS, OWASP_CONFIG, CIS_4, ISO_ACCESS],
  "ai-tools.unclaimed": [CE_ACCESS, CE_SECURE_CONFIG, OWASP_ACCESS, OWASP_CONFIG, CIS_4, ISO_ACCESS],
  "ai-tools.known-flaw": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_ASSETS, ISO_OPERATIONS, NIS2_ART21],
  "ai-tools.reachable": [CE_FIREWALLS, OWASP_CONFIG, CIS_12, CIS_4, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "ai-tools.open-sign-up": [CE_ACCESS, OWASP_ACCESS, ISO_ACCESS],

  // --- DNS / email ---
  "dns.spf-missing": [CIS_9, ISO_COMMUNICATIONS],
  "dns.spf-issues": [CIS_9, ISO_COMMUNICATIONS],
  "dns.dkim-issues": [CIS_9, ISO_COMMUNICATIONS],
  "dns.dmarc-missing": [CIS_9, ISO_COMMUNICATIONS],
  "dns.dmarc-none": [CIS_9, ISO_COMMUNICATIONS],
  "dns.dmarc-partial-enforcement": [CIS_9, ISO_COMMUNICATIONS],
  "dns.dmarc-no-reporting": [CIS_9, ISO_COMMUNICATIONS],
  "dns.caa-missing": [OWASP_CONFIG, CIS_4, ISO_COMMUNICATIONS],
  "dns.dnssec-missing": [CIS_4, ISO_OPERATIONS, NIS2_ART21],

  // Dangling DNS: an unmanaged asset still published under the domain.
  "takeover.dangling-cname": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_12, ISO_ASSETS, NIS2_ART21],
  // Domain registration: the asset everything else depends on. Expiry has no
  // clean control fit beyond asset management; the transfer lock is access
  // control over that asset.
  "domain.expired": [ISO_ASSETS, NIS2_ART21],
  "domain.expiring": [ISO_ASSETS, NIS2_ART21],
  "domain.transfer-lock-missing": [ISO_ACCESS, CIS_12],
  "dns.mta-sts-missing": [CIS_9, ISO_COMMUNICATIONS],
  "dns.mta-sts-issues": [CIS_9, ISO_COMMUNICATIONS],
  "dns.tls-rpt-missing": [CIS_9, ISO_COMMUNICATIONS],
  "dns.tls-rpt-issues": [CIS_9, ISO_COMMUNICATIONS],

  // --- Exposure / directory / cloud ---
  "exposure.exposed-file": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_3, CIS_4, PCI_REQ6, ISO_ACCESS, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "directory-listing.open-directory": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_4, PCI_REQ6, ISO_OPERATIONS],
  "cloud-misconfig.public-bucket": [CE_SECURE_CONFIG, OWASP_CONFIG, OWASP_ACCESS, CIS_3, CIS_4, PCI_REQ6, ISO_ACCESS, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "wayback-discovery.live-path": [CE_SECURE_CONFIG, OWASP_CONFIG, ISO_OPERATIONS],

  // --- Fingerprint / outdated software ---
  "fingerprint.risky-library": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_ASSETS, ISO_OPERATIONS, NIS2_ART21],

  // --- Playwright ---
  "playwright.mixed-content": [OWASP_CRYPTO, CIS_3, PCI_REQ4, ISO_COMMUNICATIONS],
  "playwright.dom-xss": [OWASP_INJECTION, CE_SECURE_CONFIG, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],

  // --- Ports ---
  "ports.risky-port": [CE_FIREWALLS, OWASP_CONFIG, CIS_12, CIS_4, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],

  // --- Recon ---
  "recon.shodan-cves": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],

  // --- Web app ---
  "webapp.dangerous-methods": [OWASP_CONFIG, CIS_4, PCI_REQ6, ISO_OPERATIONS],
  "webapp.error-disclosure": [CE_SECURE_CONFIG, OWASP_CONFIG, ISO_OPERATIONS],
  "webapp.wp-xmlrpc": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_4, PCI_REQ6, ISO_OPERATIONS],
  "webapp.wp-user-enum": [CE_ACCESS, OWASP_CONFIG, OWASP_ACCESS, CIS_4, PCI_REQ8, ISO_ACCESS],
  "webapp.wp-debug-log": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_3, ISO_OPERATIONS],
  "webapp.wp-readme": [CE_PATCHING, OWASP_CONFIG, PCI_REQ6, ISO_OPERATIONS],
  "webapp.wp-cron": [CE_SECURE_CONFIG, OWASP_CONFIG, ISO_OPERATIONS],
  "webapp.joomla-version-disclosed": [CE_PATCHING, OWASP_CONFIG, PCI_REQ6, ISO_OPERATIONS],
  "webapp.joomla-install-files": [CE_SECURE_CONFIG, OWASP_CONFIG, ISO_OPERATIONS],
  "webapp.drupal-version-disclosed": [CE_PATCHING, OWASP_CONFIG, PCI_REQ6, ISO_OPERATIONS],
  "webapp.drupal-update-php": [CE_SECURE_CONFIG, OWASP_CONFIG, OWASP_ACCESS, ISO_ACCESS, ISO_OPERATIONS],
  "webapp.drupal-jsonapi-exposed": [OWASP_CONFIG, OWASP_ACCESS, ISO_ACCESS],
  "webapp.drupal-uid1-enumerable": [CE_ACCESS, OWASP_CONFIG, OWASP_ACCESS, PCI_REQ8, ISO_ACCESS],
  "webapp.magento-env-php-exposed": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_3, CIS_4, PCI_REQ6, ISO_ACCESS, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "webapp.magento-downloader-accessible": [CE_SECURE_CONFIG, OWASP_CONFIG, ISO_OPERATIONS],
  "webapp.magento-default-admin-path": [CE_SECURE_CONFIG, OWASP_CONFIG, ISO_OPERATIONS],
  "webapp.shopify-admin-token-exposed": [CE_SECURE_CONFIG, OWASP_CONFIG, OWASP_CRYPTO, CIS_3, CIS_4, PCI_REQ6, ISO_ACCESS, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "webapp.cors-reflected-creds": [CE_ACCESS, OWASP_ACCESS, OWASP_CONFIG, CIS_4, PCI_REQ8, ISO_ACCESS],
  "webapp.cors-reflected": [OWASP_ACCESS, OWASP_CONFIG, CIS_4, ISO_ACCESS],
  "webapp.vulnerable-js-lib": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "webapp.missing-sri": [OWASP_INTEGRITY, CIS_16, PCI_REQ6, ISO_OPERATIONS],
  // Third-party script inventory (scriptInventory.ts): 6.4.3's inventory and
  // authorisation, 11.6.1's change detection, and CIS 16.4's inventory of
  // third-party software components.
  "script-inventory.unreviewed": [PCI_6_4_3, PCI_11_6_1, OWASP_INTEGRITY, CIS_16],
  // Cookie consent (cookieConsent.ts): a privacy-law (PECR/GDPR) obligation.
  // ISO A.5.34 (privacy and protection of PII) is the honest fit within the
  // frameworks this table models; CIS 3 covers the data-protection angle.
  "cookie-consent.tracker-before-consent": [ISO_PRIVACY, CIS_3],
  "cookie-consent.no-cmp-detected": [ISO_PRIVACY],

  // --- Third-party threat intel ---
  "safe-browsing.flagged": [CE_MALWARE, CIS_9, CIS_7, NIS2_ART21, DORA_ART9],

  // --- WPScan Vulnerability Database ---
  "wpvdb.plugin-vulnerability": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "wpvdb.theme-vulnerability": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],

  // --- Software CVE DB (E-24) — WordPress core / PHP / Apache CVE matches,
  // same "outdated software" category as fingerprint.risky-library above.
  "softwareCveDb.wordpressCore": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_ASSETS, ISO_OPERATIONS, NIS2_ART21],
  "softwareCveDb.nvdCpe": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_ASSETS, ISO_OPERATIONS, NIS2_ART21],

  // --- Extended tool suite (scheduled scans only) ---
  "sqlmap.sqli": [OWASP_INJECTION, CE_SECURE_CONFIG, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "commix.command-injection": [OWASP_INJECTION, CE_SECURE_CONFIG, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "dalfox.reflected-xss": [OWASP_INJECTION, CE_SECURE_CONFIG, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "nmap.dangerous-port": [CE_FIREWALLS, OWASP_CONFIG, CIS_12, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "network-exposure.open-port": [CE_FIREWALLS, OWASP_CONFIG, CIS_12, CIS_4, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  // A known CVE in an exposed service's version, and that service past end of
  // life: patching gaps, mapped as softwareCveDb.nvdCpe and eol.unsupported are.
  // service-version-unknown is informational and deliberately unmapped.
  "network-exposure.service-cve": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_ASSETS, ISO_OPERATIONS, NIS2_ART21],
  "network-exposure.service-eol": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "secretScan.exposed-secret": [OWASP_CRYPTO, CE_SECURE_CONFIG, CIS_3, CIS_16, PCI_REQ8, ISO_ACCESS, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "dependency-manifest.npm": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "dependency-manifest.pip": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "dependency-manifest.composer": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "dependency-manifest.go": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "dependency-manifest.maven": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "dependency-manifest.ruby": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "dependency-manifest.cargo": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "dependency-manifest.nuget": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "dependency-manifest.additional-vulnerable": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  // Typosquat/supply-chain risk (typosquatRisk.ts) is a different failure
  // mode from an outdated-but-legitimate package — same refs as zizmor's
  // "supply-chain-integrity" category above.
  "dependency-manifest.typosquat-risk": [OWASP_INTEGRITY, OWASP_SUPPLY_CHAIN, CE_PATCHING, CIS_7, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  // An unclaimed private package name (unclaimedPackage.ts) is about where code
  // comes from, not about patching: integrity and supply-chain controls only.
  "dependency-manifest.unclaimed-package": [OWASP_INTEGRITY, CIS_16, NIS2_ART21, DORA_ART9],
  // Licence compliance (dependencyLicense.ts, deps.dev data) is a software-asset
  // governance concern, not a vulnerability: knowing what you depend on and under
  // what terms. Maps to asset management and supply-chain risk management.
  "dependency-license.copyleft": [ISO_ASSETS, NIS2_ART21],
  "dependency-license.unknown": [ISO_ASSETS, NIS2_ART21],
  "docker-base-image.unpinned-tag": [CE_SECURE_CONFIG, OWASP_CONFIG, ISO_OPERATIONS],
  "docker-base-image.outdated-base": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  // Unsupported software on the site itself (endOfLife.ts). Not
  // eol.approaching: software still inside its support window isn't a gap.
  "eol.unsupported": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  // Same family as dependency-manifest.*/docker-base-image.outdated-base —
  // a real, installed-package CVE inside the base image.
  "trivy-image.vulnerable-package": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  // Same family as docker-base-image.unpinned-tag — a build/infra
  // configuration weakness, not a vulnerable component.
  "trivy-config.misconfiguration": [CE_SECURE_CONFIG, OWASP_CONFIG, ISO_OPERATIONS, NIS2_ART21],

  // --- Authenticated scanning (Sprint 3) ---
  "auth-check.missing-headers": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_4, PCI_REQ6, ISO_OPERATIONS],
  "auth-check.csp-absent": [OWASP_CONFIG, CIS_4, PCI_REQ6, ISO_OPERATIONS],
  "auth-check.session-cookie-insecure": [CE_ACCESS, OWASP_CONFIG, OWASP_ACCESS, CIS_4, PCI_REQ8, ISO_ACCESS],
  "auth-check.cors-wildcard": [CE_ACCESS, OWASP_ACCESS, OWASP_CONFIG, CIS_4, PCI_REQ8, ISO_ACCESS],

  // --- WAF detection ---
  // No Cyber Essentials entry: the scheme doesn't ask for a WAF.
  "whatwaf.no-waf": [OWASP_CONFIG, CIS_4, NIS2_ART21],
  "whatwaf.waf-bypass": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_4],

  // --- WPScan CLI ---
  "wpscan.theme-vulnerability": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "wpscan.config-backup": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_3, CIS_4, PCI_REQ6, ISO_ACCESS, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "wpscan.db-export": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_3, CIS_4, PCI_REQ6, ISO_ACCESS, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "wpscan.timthumb": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],

  // --- CMSmap ---
  "cmsmap.vulnerability": [CE_PATCHING, OWASP_SUPPLY_CHAIN, CIS_7, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "cmsmap.misconfiguration": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_4, PCI_REQ6, ISO_OPERATIONS],

  // --- OSINT / metadata ---
  "metadataLeak.email": [OWASP_CONFIG, CIS_3, ISO_ACCESS],
  "metadataLeak.internal-ip": [OWASP_CONFIG, CIS_3, ISO_ACCESS, NIS2_ART21],
  "metadataLeak.path": [OWASP_CONFIG, CIS_3, ISO_ACCESS],
  "metadataLeak.author": [OWASP_CONFIG, CIS_3],
  "metadataLeak.gps": [OWASP_CONFIG, CIS_3],

  // --- ZAP AJAX Spider ---
  "zapAjaxSpider.hidden-endpoint": [OWASP_CONFIG, CIS_3],

  // --- API scanning (Kiterunner / Arjun) ---
  "kiterunner.hidden-api-endpoint": [OWASP_CONFIG, CIS_3],
  "arjun.hidden-parameter": [OWASP_CONFIG, CIS_3],

  // --- Session / business logic ---
  "sessionCheck.no-rate-limit": [OWASP_AUTH, CIS_16],
  "sessionCheck.session-fixation": [OWASP_AUTH, CIS_16],
  "sessionCheck.idor-indicator": [OWASP_ACCESS, CIS_3],
  "sessionCheck.weak-session-token": [OWASP_AUTH, CIS_16],

  // --- Cloud posture (E-32) ---
  "cloudPosture.awsPublicS3": [CE_SECURE_CONFIG, OWASP_CONFIG, OWASP_ACCESS, CIS_3, CIS_4, PCI_REQ6, ISO_ACCESS, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "cloudPosture.awsPublicS3Policy": [CE_SECURE_CONFIG, OWASP_CONFIG, OWASP_ACCESS, CIS_3, CIS_4, PCI_REQ6, ISO_ACCESS, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "cloudPosture.awsAccountPublicAccess": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_3, CIS_4, ISO_OPERATIONS, NIS2_ART21],
  "cloudPosture.azurePublicBlob": [CE_SECURE_CONFIG, OWASP_CONFIG, OWASP_ACCESS, CIS_3, CIS_4, PCI_REQ6, ISO_ACCESS, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "cloudPosture.azureHttpTraffic": [CE_SECURE_CONFIG, OWASP_CRYPTO, CIS_3, PCI_REQ4, ISO_COMMUNICATIONS, NIS2_ART21],
  "cloudPosture.azureWeakTls": [CE_SECURE_CONFIG, OWASP_CRYPTO, CIS_3, PCI_REQ4, ISO_COMMUNICATIONS],
  "cloudPosture.gcpPublicBucket": [CE_SECURE_CONFIG, OWASP_CONFIG, OWASP_ACCESS, CIS_3, CIS_4, PCI_REQ6, ISO_ACCESS, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "cloudPosture.gcpPublicAccessPrevention": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_3, CIS_4, ISO_OPERATIONS, NIS2_ART21],
  "cloudPosture.gcpUniformAccess": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_3, CIS_4, ISO_OPERATIONS, NIS2_ART21],

  // --- Cloud posture: IAM / encryption (SCALE-3) ---
  "cloudPosture.awsIamPasswordPolicy": [CE_ACCESS, OWASP_AUTH, CIS_16, PCI_REQ8, ISO_ACCESS, NIS2_ART21],
  "cloudPosture.azureInfraEncryption": [CE_SECURE_CONFIG, OWASP_CRYPTO, CIS_3, PCI_REQ4, ISO_COMMUNICATIONS],

  // --- Microsoft 365 / Entra ID posture (P1-4) ---
  // Cyber Essentials' user access control requirement asks for MFA on cloud
  // services, admin accounts kept to the people who need them, and accounts
  // only for people who should have them; the guest and app-consent settings
  // are that same requirement. Cyber Essentials doesn't ask for logging, so
  // the sign-in log row cites CIS Controls and ISO only: the CIS M365 audit
  // recommendation is the Purview audit log, which Graph can't read.
  "m365.noSecurityBaseline": [CE_ACCESS, CE_SECURE_CONFIG, CIS365_MFA_ALL, CIS365_LEGACY_AUTH, OWASP_AUTH, CIS_6, PCI_REQ8, ISO_ACCESS, NIS2_ART21],
  "m365.mfaNotEnforcedAllUsers": [CE_ACCESS, CIS365_MFA_ALL, OWASP_AUTH, CIS_6, PCI_REQ8, ISO_ACCESS, NIS2_ART21, DORA_ART9],
  "m365.mfaNotEnforcedAdmins": [CE_ACCESS, CIS365_MFA_ADMINS, OWASP_AUTH, CIS_6, PCI_REQ8, ISO_ACCESS, NIS2_ART21, DORA_ART9],
  "m365.legacyAuthAllowed": [CE_ACCESS, CE_SECURE_CONFIG, CIS365_LEGACY_AUTH, OWASP_AUTH, CIS_6, PCI_REQ8, ISO_ACCESS, NIS2_ART21],
  "m365.tooManyGlobalAdmins": [CE_ACCESS, CIS365_GLOBAL_ADMINS, CIS_5, CIS_6, ISO_ACCESS, NIS2_ART21],
  "m365.singleGlobalAdmin": [CE_ACCESS, CIS365_GLOBAL_ADMINS, CIS_5, ISO_ACCESS],
  "m365.externalForwarding": [CE_SECURE_CONFIG, CIS365_FORWARDING, CIS_3, CIS_9, ISO_COMMUNICATIONS, NIS2_ART21],
  "m365.guestAccessUnrestricted": [CE_ACCESS, CIS365_GUEST_ACCESS, OWASP_ACCESS, CIS_6, ISO_ACCESS],
  "m365.guestInvitesUnrestricted": [CE_ACCESS, CIS365_GUEST_INVITES, CIS_5, CIS_6, ISO_ACCESS],
  "m365.userConsentUnrestricted": [CE_ACCESS, CE_SECURE_CONFIG, CIS365_USER_CONSENT, CIS_6, ISO_ACCESS, NIS2_ART21],
  "m365.signInLogsUnavailable": [CIS_8, ISO_OPERATIONS, NIS2_ART21],
  "workspace.adminsWithout2sv": [CE_ACCESS, CIS_6, ISO_ACCESS, NIS2_ART21],
  "workspace.2svNotEnforced": [CE_ACCESS, CIS_6, ISO_ACCESS, NIS2_ART21],
  "workspace.tooManySuperAdmins": [CE_ACCESS, CIS_5, CIS_6, ISO_ACCESS],
  "workspace.singleSuperAdmin": [CIS_5, ISO_ACCESS],
  "m365.usersCanRegisterApps": [CE_ACCESS, CE_SECURE_CONFIG, CIS365_APP_REGISTRATION, CIS_6, ISO_ACCESS, NIS2_ART21],
  "m365.passwordsExpire": [CE_ACCESS, CIS365_PASSWORD_EXPIRY, CIS_5, ISO_ACCESS],
  "m365.syncedGlobalAdmin": [CE_ACCESS, CIS365_CLOUD_ONLY_ADMINS, CIS_5, CIS_6, ISO_ACCESS, NIS2_ART21],
  "m365.weakMfaMethodsEnabled": [CE_ACCESS, CIS365_WEAK_AUTH_METHODS, CIS_6, ISO_ACCESS, NIS2_ART21],

  // --- Strix AI pentest (Sprint 18) ---
  "strix.finding": [CE_SECURE_CONFIG, OWASP_INJECTION, OWASP_CONFIG, CIS_7, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],

  // --- Cairn autonomous exploitation (AGPL-3.0, subprocess-isolated) ---
  "cairn.finding": [CE_SECURE_CONFIG, OWASP_INJECTION, OWASP_CONFIG, OWASP_ACCESS, CIS_7, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],

  // --- API spec scanning (E-33) ---
  "api-spec.auth-bypass": [CE_ACCESS, OWASP_ACCESS, OWASP_AUTH, CIS_16, PCI_REQ8, ISO_ACCESS, NIS2_ART21, DORA_ART9],
  "api-spec.method-confusion": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_4, CIS_16, PCI_REQ6, ISO_OPERATIONS],
  "api-spec.schema-violation": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_16, PCI_REQ6, ISO_OPERATIONS],
  "api-spec.excessive-data": [CE_SECURE_CONFIG, OWASP_ACCESS, CIS_3, CIS_16, PCI_REQ6, ISO_ACCESS, NIS2_ART21],
  "api-spec.undocumented-fields": [CE_SECURE_CONFIG, OWASP_ACCESS, CIS_3, CIS_16, PCI_REQ6, ISO_ACCESS],
  "api-signed-in.shared-cache": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_3, CIS_16, PCI_REQ6, ISO_ACCESS],
  "api-spec.sqli": [OWASP_INJECTION, CE_SECURE_CONFIG, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "api-spec.xss": [OWASP_INJECTION, CE_SECURE_CONFIG, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],
  "api-spec.sqli-path": [OWASP_INJECTION, CE_SECURE_CONFIG, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21, DORA_ART9],

  // --- Business logic (passive) ---
  "business-logic.csrf-missing": [CE_SECURE_CONFIG, OWASP_ACCESS, CIS_16, PCI_REQ6, ISO_OPERATIONS],
  "business-logic.external-form-action": [OWASP_CONFIG, CIS_16, ISO_OPERATIONS],
  "business-logic.autocomplete-sensitive": [CE_SECURE_CONFIG, OWASP_CONFIG, CIS_4, PCI_REQ6, ISO_OPERATIONS],
  "business-logic.sequential-url": [OWASP_ACCESS, CIS_16, ISO_OPERATIONS],
  "business-logic.predictable-ids": [OWASP_ACCESS, CIS_3, CIS_16, PCI_REQ6, ISO_ACCESS],
  "business-logic.open-redirect": [CE_SECURE_CONFIG, OWASP_ACCESS, CIS_16, PCI_REQ6, ISO_OPERATIONS, NIS2_ART21],
  "business-logic.no-rate-limit": [CE_ACCESS, OWASP_AUTH, CIS_16, PCI_REQ8, ISO_ACCESS],
};

const COMPLIANCE_MAP: Record<string, ComplianceRef[]> = Object.fromEntries(
  Object.entries(CURATED_MAP).map(([checkId, refs]) => [checkId, isoControls(withCrosswalk(refs))])
);

/** The part of a checkId before its first ":" — see module header. */
function baseCheckId(checkId: string): string {
  const idx = checkId.indexOf(":");
  const base = idx === -1 ? checkId : checkId.slice(0, idx);
  // crawl.auth.* (signed-in crawl) and katana.* (katana-found pages) are copies
  // of crawl.*: same fix, same mapping.
  // Undocumented fields are the same problem signed in as signed out.
  return base.replace(/^(?:crawl\.auth|katana)\./, "crawl.").replace(/^api-signed-in\.(?=excessive-data|undocumented-fields)/, "api-spec.");
}

/** Returns [] (not undefined) when nothing maps — callers can treat an empty array and a missing checkId identically. */
export function getComplianceRefs(checkId: string | undefined): ComplianceRef[] {
  if (!checkId) return [];
  return COMPLIANCE_MAP[baseCheckId(checkId)] ?? [];
}

/** Labels an older scan may hold, by the control or ISO topic that replaced each. */
const REPLACED_CONTROLS: Readonly<Record<string, ComplianceRef>> = {
  "A01:2021 – Broken Access Control": OWASP_ACCESS,
  "A02:2021 – Cryptographic Failures": OWASP_CRYPTO,
  "A03:2021 – Injection": OWASP_INJECTION,
  "A05:2021 – Security Misconfiguration": OWASP_CONFIG,
  "A06:2021 – Vulnerable and Outdated Components": OWASP_SUPPLY_CHAIN,
  "A07:2021 – Identification and Authentication Failures": OWASP_AUTH,
  "A08:2021 – Software and Data Integrity Failures": OWASP_INTEGRITY,
  "A.8 – Asset Management": ISO_ASSETS,
  "A.9 – Access Control": ISO_ACCESS,
  "A.12 – Operations Security": ISO_OPERATIONS,
  "A.13 – Communications Security": ISO_COMMUNICATIONS,
  "A.18 – Compliance": ISO_PRIVACY,
};
/** The labels isoControls() reads to choose a control. It compares by identity, and a stored label is a copy. */
const ISO_CLUES = [CE_PATCHING, CE_FIREWALLS, CIS_8, CIS_9];

/**
 * A stored finding's references as they are today. It keeps the ones it was
 * given on the day of the scan, which may name an edition since replaced (ISO
 * 27001:2013, OWASP Top 10:2021). Those match no control we now list, so the
 * control would show as clean. A check we still map gets today's references; for
 * one that is gone, the stored labels are brought up to date.
 */
export function currentComplianceRefs(finding: { checkId?: string; complianceRefs?: ComplianceRef[] }): ComplianceRef[] {
  const mapped = getComplianceRefs(finding.checkId);
  if (mapped.length > 0) return mapped;
  return isoControls(
    (finding.complianceRefs ?? []).map((r) => {
      if (Object.hasOwn(REPLACED_CONTROLS, r.control)) return REPLACED_CONTROLS[r.control];
      return ISO_CLUES.find((c) => c.framework === r.framework && c.control === r.control) ?? r;
    })
  );
}

export const COMPLIANCE_FRAMEWORK_LABELS: Record<ComplianceFramework, string> = {
  "cyber-essentials": "Cyber Essentials",
  "owasp-top-10": "OWASP Top 10",
  "cis-controls-v8": "CIS Controls v8",
  "cis-m365": "CIS Microsoft 365",
  "iso-27001": "ISO 27001",
  "pci-dss": "PCI DSS",
  "nis2": "NIS2",
  "dora": "DORA",
  "soc2": "SOC 2",
  "hipaa": "HIPAA",
};

/**
 * The full set of controls this app's mapping ever cites per framework —
 * derived from COMPLIANCE_MAP itself (never a hand-maintained second list
 * that could drift out of sync with it). Used as a fixed denominator for
 * "coverage" calculations (e.g. E-28's compliance-trend chart): "how many
 * of the controls we actually check for are currently clean" needs a
 * stable universe of controls to divide by, not just whichever ones
 * happen to appear in one scan's findings.
 */
export const ALL_CONTROLS_BY_FRAMEWORK: Record<ComplianceFramework, ReadonlySet<string>> = (() => {
  // Seeded from COMPLIANCE_FRAMEWORK_LABELS' own keys rather than a second
  // hand-typed framework list, so this can never drift out of sync with the
  // ComplianceFramework union the way a hand-listed Record would.
  const frameworks = Object.keys(COMPLIANCE_FRAMEWORK_LABELS) as ComplianceFramework[];
  const byFramework = Object.fromEntries(frameworks.map((f) => [f, new Set<string>()])) as Record<
    ComplianceFramework,
    Set<string>
  >;
  for (const refs of Object.values(COMPLIANCE_MAP)) {
    for (const ref of refs) byFramework[ref.framework].add(ref.control);
  }
  return byFramework;
})();
