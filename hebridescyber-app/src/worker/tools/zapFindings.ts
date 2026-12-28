// ZAP alerts to findings. ZAP raises one alert per address (and, for its User
// Agent Fuzzer, per browser name it tried), so one thing to fix used to arrive
// as dozens of findings with the same checkId and no way to tell them apart.
// They become one finding that says how often, where, and with what input.
import type { Finding } from "../../lib/scanners/index";
import { isReflectedXss } from "../../lib/scanners/proofOfExploit";
import type { ZapAlert } from "./zap";

const MAX_LISTED_ADDRESSES = 10;
const MAX_LISTED_INPUTS = 5;
const MAX_ITEM_LENGTH = 160;

const SEVERITIES: Finding["severity"][] = ["info", "low", "medium", "high", "critical"];

function zapRiskToSeverity(risk: string): Finding["severity"] {
  const severity = risk.toLowerCase() as Finding["severity"];
  return ["high", "medium", "low"].includes(severity) ? severity : "info";
}

function list(values: (string | undefined)[], max: number): string | null {
  const unique = [...new Set(values.filter((v): v is string => Boolean(v)))];
  if (unique.length === 0) return null;
  const shown = unique.slice(0, max).map((v) => (v.length > MAX_ITEM_LENGTH ? `${v.slice(0, MAX_ITEM_LENGTH)}…` : v));
  return `${shown.join(", ")}${unique.length > max ? ` (and ${unique.length - max} more)` : ""}`;
}

export function zapFindings(alerts: ZapAlert[]): Finding[] {
  const groups = new Map<string, ZapAlert[]>();
  for (const alert of alerts) {
    // proofOfExploit.ts re-checks each reflected-XSS alert at its own address
    // and parameter, so those stay apart.
    const key = isReflectedXss({ checkId: `zap.alert:${alert.name}` } as Finding) ? `${alert.name}\n${alert.url}\n${alert.param ?? ""}` : alert.name;
    groups.set(key, [...(groups.get(key) ?? []), alert]);
  }

  return [...groups.values()].map((group) => {
    // The worst alert leads: its text and severity are the finding's.
    const rank = (a: ZapAlert) => SEVERITIES.indexOf(zapRiskToSeverity(a.risk));
    const lead = group.reduce((worst, a) => (rank(a) > rank(worst) ? a : worst));
    const addresses = list(group.map((a) => a.url), MAX_LISTED_ADDRESSES);
    const inputs = list(group.map((a) => a.attack), MAX_LISTED_INPUTS);
    const seen = [
      addresses && `${group.length > 1 ? `Reported ${group.length} times, at` : "Seen at"}: ${addresses}`,
      inputs && `Test input: ${inputs}`,
    ].filter(Boolean);
    return {
      checkId: `zap.alert:${lead.name}`,
      severity: zapRiskToSeverity(lead.risk),
      title: `[ZAP] ${lead.name}`,
      detail: [lead.description || lead.solution || "No additional detail.", ...seen].join("\n\n"),
      // alert.solution is ZAP's own fix guidance for this alert type.
      remediation: lead.solution || undefined,
      // Lets proofOfExploit.ts re-check a reflected-XSS alert with one harmless probe.
      ...(lead.url && lead.param ? { metadata: { url: lead.url, parameter: lead.param } } : {}),
    };
  });
}
