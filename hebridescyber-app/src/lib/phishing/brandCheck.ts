// Brand check for simulation templates (design §6.7, ⚑ D4). Pure.
//
// While real-brand impersonation is off, a template that names a well-known
// brand, government body or bank in its subject, sender or body can't be
// approved, and the author is told which word matched and where. The list is
// curated rather than complete: it covers the names most often imitated in
// phishing aimed at UK organisations. Look-alike spellings (0 for o, 1 for l,
// accents, invisible characters, letters split by dots or spaces) are folded
// before matching.

export type BrandEntry = {
  name: string;
  category: "technology" | "delivery" | "government" | "bank" | "payments" | "retail" | "telecoms" | "social";
  /** Phrases to look for, lowercase. */
  terms: string[];
  /** Short or everyday words ("Sky", "Wise") only count when capitalised as the brand writes them. */
  exact?: string[];
};

export const BRAND_LIST: readonly BrandEntry[] = [
  { name: "Microsoft", category: "technology", terms: ["microsoft", "office 365", "office365", "microsoft 365", "onedrive", "sharepoint", "hotmail", "xbox"], exact: ["Outlook", "Azure"] },
  { name: "Google", category: "technology", terms: ["google", "gmail", "google drive", "youtube"] },
  { name: "Apple", category: "technology", terms: ["icloud", "itunes", "app store", "apple id"], exact: ["Apple"] },
  { name: "Amazon", category: "retail", terms: ["amazon", "aws", "prime video"] },
  { name: "Adobe", category: "technology", terms: ["adobe", "acrobat"] },
  { name: "DocuSign", category: "technology", terms: ["docusign"] },
  { name: "Dropbox", category: "technology", terms: ["dropbox"] },
  { name: "Zoom", category: "technology", terms: ["zoom meeting", "zoom video"], exact: ["Zoom"] },
  { name: "Slack", category: "technology", terms: [], exact: ["Slack"] },
  { name: "Xero", category: "technology", terms: ["xero"] },
  { name: "QuickBooks", category: "technology", terms: ["quickbooks", "intuit"] },
  { name: "Sage", category: "technology", terms: ["sage accounting", "sage payroll"], exact: ["Sage"] },
  { name: "Netflix", category: "retail", terms: ["netflix"] },
  { name: "eBay", category: "retail", terms: ["ebay"] },
  { name: "DHL", category: "delivery", terms: ["dhl"] },
  { name: "Royal Mail", category: "delivery", terms: ["royal mail", "royalmail", "parcelforce"] },
  { name: "Evri", category: "delivery", terms: ["evri", "myhermes"], exact: ["Hermes"] },
  { name: "DPD", category: "delivery", terms: ["dpd"] },
  { name: "UPS", category: "delivery", terms: [], exact: ["UPS"] },
  { name: "FedEx", category: "delivery", terms: ["fedex"] },
  { name: "Yodel", category: "delivery", terms: ["yodel"] },
  { name: "Post Office", category: "delivery", terms: [], exact: ["Post Office"] },
  { name: "HMRC", category: "government", terms: ["hmrc", "hm revenue", "revenue and customs", "revenue & customs"] },
  { name: "GOV.UK", category: "government", terms: ["gov.uk", "govuk"] },
  { name: "DVLA", category: "government", terms: ["dvla"] },
  { name: "NHS", category: "government", terms: ["nhs"] },
  { name: "TV Licensing", category: "government", terms: ["tv licensing", "tv licence", "tv license"] },
  { name: "Companies House", category: "government", terms: ["companies house"] },
  { name: "DWP", category: "government", terms: ["dwp", "universal credit", "department for work and pensions"] },
  { name: "Police and Action Fraud", category: "government", terms: ["action fraud", "metropolitan police"] },
  { name: "NCSC", category: "government", terms: ["ncsc", "national cyber security centre"] },
  { name: "Ofcom", category: "government", terms: ["ofcom"] },
  { name: "Barclays", category: "bank", terms: ["barclays", "barclaycard"] },
  { name: "HSBC", category: "bank", terms: ["hsbc"] },
  { name: "Lloyds", category: "bank", terms: ["lloyds bank", "lloyds"] },
  { name: "NatWest", category: "bank", terms: ["natwest", "nat west"] },
  { name: "RBS", category: "bank", terms: ["royal bank of scotland"], exact: ["RBS"] },
  { name: "Santander", category: "bank", terms: ["santander"] },
  { name: "Nationwide", category: "bank", terms: ["nationwide building society"], exact: ["Nationwide"] },
  { name: "Halifax", category: "bank", terms: ["halifax"] },
  { name: "Bank of Scotland", category: "bank", terms: ["bank of scotland"] },
  { name: "TSB", category: "bank", terms: ["tsb"] },
  { name: "Monzo", category: "bank", terms: ["monzo"] },
  { name: "Starling", category: "bank", terms: ["starling bank"] },
  { name: "Metro Bank", category: "bank", terms: ["metro bank"] },
  { name: "Tesco Bank", category: "bank", terms: ["tesco bank", "tesco"] },
  { name: "Virgin Money", category: "bank", terms: ["virgin money"] },
  { name: "Co-operative Bank", category: "bank", terms: ["co-operative bank", "cooperative bank"] },
  { name: "American Express", category: "payments", terms: ["american express", "amex"] },
  { name: "Visa and Mastercard", category: "payments", terms: ["mastercard"], exact: ["VISA"] },
  { name: "PayPal", category: "payments", terms: ["paypal"] },
  { name: "Stripe", category: "payments", terms: [], exact: ["Stripe"] },
  { name: "Wise", category: "payments", terms: ["transferwise"], exact: ["Wise"] },
  { name: "Revolut", category: "payments", terms: ["revolut"] },
  { name: "Coinbase", category: "payments", terms: ["coinbase", "binance"] },
  { name: "BT", category: "telecoms", terms: ["bt broadband", "openreach"], exact: ["BT"] },
  { name: "Vodafone", category: "telecoms", terms: ["vodafone"] },
  { name: "EE", category: "telecoms", terms: [], exact: ["EE"] },
  { name: "O2", category: "telecoms", terms: [], exact: ["O2"] },
  { name: "Three", category: "telecoms", terms: ["three mobile"] },
  { name: "Sky", category: "telecoms", terms: ["sky broadband"], exact: ["Sky"] },
  { name: "Virgin Media", category: "telecoms", terms: ["virgin media"] },
  { name: "Facebook and Meta", category: "social", terms: ["facebook", "instagram", "whatsapp"], exact: ["Meta"] },
  { name: "LinkedIn", category: "social", terms: ["linkedin"] },
  { name: "X (Twitter)", category: "social", terms: ["twitter"] },
  { name: "TikTok", category: "social", terms: ["tiktok"] },
];

export type BrandField = "subject" | "sender name" | "sender address" | "body";
export type BrandMatch = { brand: string; field: BrandField; term: string };

const LEET: Record<string, string> = { "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a", "|": "l" };

/** Lowercase, accents and invisible characters removed, look-alike digits folded, separators to single spaces. */
export function foldForBrandCheck(text: string): string {
  return text
    .normalize("NFKD")
    .replace(/[̀-ͯ]/g, "")
    .replace(/[​-‏⁠﻿­]/g, "")
    .toLowerCase()
    .replace(/[013457$@|]/g, (c) => LEET[c] ?? c)
    .replace(/[^a-z&.]+/g, " ")
    // "m.i.c.r.o.s.o.f.t" and "p a y p a l": single letters split by dots or spaces.
    .replace(/\b(?:[a-z][ .]){2,}[a-z]\b/g, (run) => run.replace(/[ .]/g, ""))
    .replace(/\s+/g, " ")
    .trim();
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const FOLDED_TERMS = BRAND_LIST.map((b) => ({
  brand: b,
  terms: b.terms.map((t) => ({ term: t, re: new RegExp(`(?:^|[ .])${escapeRe(foldForBrandCheck(t))}(?:$| |\\.)`) })),
  exact: (b.exact ?? []).map((t) => ({ term: t, re: new RegExp(`(?<![A-Za-z0-9])${escapeRe(t)}(?![A-Za-z0-9])`) })),
}));

/** Brands named in one piece of text. The customer's own company name is never a match. */
export function findBrands(text: string, field: BrandField, ownName?: string | null): BrandMatch[] {
  if (!text) return [];
  let raw = text;
  if (ownName && ownName.trim().length >= 3) raw = raw.split(ownName.trim()).join(" ");
  const folded = ` ${foldForBrandCheck(raw)} `;
  const matches: BrandMatch[] = [];
  for (const { brand, terms, exact } of FOLDED_TERMS) {
    const hit = terms.find((t) => t.re.test(folded)) ?? exact.find((t) => t.re.test(raw));
    if (hit) matches.push({ brand: brand.name, field, term: hit.term });
  }
  return matches;
}

export type BrandCheckInput = { subject: string; senderName: string; senderLocalPart: string; bodyText: string; companyName?: string | null };

/** Every brand match across the parts of a template staff would see. */
export function checkTemplateBrands(input: BrandCheckInput): BrandMatch[] {
  return [
    ...findBrands(input.subject, "subject", input.companyName),
    ...findBrands(input.senderName, "sender name", input.companyName),
    ...findBrands(input.senderLocalPart.replace(/[._-]/g, " "), "sender address", input.companyName),
    ...findBrands(input.bodyText, "body", input.companyName),
  ];
}

export function describeBrandMatch(m: BrandMatch): string {
  return `The ${m.field} mentions ${m.brand} ("${m.term}"). Simulations can't imitate real brands, government bodies or banks, so reword it as a generic or internal email.`;
}
