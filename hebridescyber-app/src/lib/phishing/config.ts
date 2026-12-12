// Phishing awareness configuration (docs/PHISHING-AWARENESS-DESIGN.md).
//
// Nothing is sent to anyone's staff until BOTH of these are set:
//   PHISHING_ENABLED=true                 (off by default; waits on OT-59, the
//                                          legal and insurer sign-off)
//   PHISHING_SIMULATION_DOMAINS=a.example (dedicated sending domains and a
//                                          provider whose terms allow
//                                          simulations; OT-60)
// Until then the only email this feature sends is a preview to the signed-in
// author's own address (sender.ts decideSend).
//
// PHISHING_TOKEN_SECRET signs every tracked link (links.ts). Without it no
// link can be made, so nothing can be sent or tracked at all.
// PHISHING_LANDING_BASE_URL optionally puts the lesson pages on a neutral
// host; it defaults to the site URL.

/** Our own domains, which simulations never send from (design §3.5). */
export const OWN_DOMAINS = ["hebridescyber.co.uk", "hebridescyber.com"] as const;

/** Real-brand impersonation in templates (design ⚑ D4). Off; changing it is an owner decision. */
export const BRAND_IMPERSONATION_ALLOWED = false;

/** Phase 1 (design ⚑ D10): our engineer reviews every customer template before it can be sent. */
export const ENGINEER_REVIEW_REQUIRED = true;

/** Plan tier for the customer-facing pages (design §5 phase 2: Pro and up). */
export const PHISHING_TIER = "pro" as const;

const DOMAIN_RE = /^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export function isOwnDomain(domain: string): boolean {
  const d = domain.toLowerCase();
  return OWN_DOMAINS.some((own) => d === own || d.endsWith(`.${own}`));
}

/** A lowercased hostname, or null when it isn't one. */
export function normaliseDomain(value: string): string | null {
  const d = value.trim().toLowerCase().replace(/\.$/, "");
  return DOMAIN_RE.test(d) ? d : null;
}

/** The configured simulation domains: valid hostnames that are not ours, deduplicated. */
export function parseSimulationDomains(raw: string | undefined): string[] {
  if (!raw) return [];
  const out = new Set<string>();
  for (const part of raw.split(/[,\s]+/)) {
    const d = normaliseDomain(part);
    if (d && !isOwnDomain(d)) out.add(d);
  }
  return [...out];
}

export type PhishingConfig = {
  enabled: boolean;
  simulationDomains: string[];
  tokenSecret: string | null;
  landingBaseUrl: string;
  siteUrl: string;
};

function httpsBase(value: string | undefined): string | null {
  if (!value) return null;
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" && url.hostname !== "localhost") return null;
    return url.origin;
  } catch {
    return null;
  }
}

export function readPhishingConfig(env: Record<string, string | undefined> = process.env): PhishingConfig {
  const siteUrl = httpsBase(env.NEXT_PUBLIC_SITE_URL) ?? "https://www.hebridescyber.co.uk";
  const secret = env.PHISHING_TOKEN_SECRET?.trim() ?? "";
  return {
    enabled: env.PHISHING_ENABLED === "true",
    simulationDomains: parseSimulationDomains(env.PHISHING_SIMULATION_DOMAINS),
    tokenSecret: secret.length >= 32 ? secret : null,
    landingBaseUrl: httpsBase(env.PHISHING_LANDING_BASE_URL) ?? siteUrl,
    siteUrl,
  };
}

/** Live sends are possible only with the flag on and at least one simulation domain. */
export function liveSendingAvailable(config: Pick<PhishingConfig, "enabled" | "simulationDomains">): boolean {
  return config.enabled && config.simulationDomains.length > 0;
}
