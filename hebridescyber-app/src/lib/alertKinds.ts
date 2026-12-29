// The alerts about a customer's own sites that they can switch off one by one
// (subscriptions.alerts_off, migration 130). Everything is on until switched off.
export const ALERT_KINDS = ["new_hostnames", "dns_changes", "new_services", "lookalike_domains", "certificates", "hosts_gone", "quiet_devices", "device_protection", "slow_site", "software_flaws"] as const;
export type AlertKind = (typeof ALERT_KINDS)[number];

export const ALERT_KIND_LABELS: Record<AlertKind, string> = {
  new_hostnames: "A new web address appears on your domain",
  dns_changes: "Your domain's DNS or email settings change, or a site moves to another network",
  new_services: "A scan sees a new service or new software on your site",
  lookalike_domains: "Someone registers a domain that looks like yours (switched off, we also stop looking)",
  certificates: "A site's certificate is about to run out, or comes from a new issuer",
  hosts_gone: "One of your web addresses disappears from DNS and is still gone a day later",
  quiet_devices: "A device with the agent hasn't reported for two weeks",
  device_protection: "A device with the agent has a protection switched off, a nearly full disk or another new problem",
  slow_site: "A site loads much more slowly than usual, two scans in a row",
  software_flaws: "A flaw being used in attacks turns up in a software parts list you uploaded",
};

/** What's stored, without anything we don't recognise. */
export const readAlertsOff = (stored: unknown): AlertKind[] => ALERT_KINDS.filter((k) => Array.isArray(stored) && stored.includes(k));
