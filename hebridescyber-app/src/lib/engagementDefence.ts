// The defence check: did the customer's own monitoring notice the test? After
// (or during) an engagement the analyst shares a log of what was run, when and
// against which system. The customer looks for each entry in their own logs and
// alerts and says what happened. This turns the answers into a result: how much
// was noticed, how quickly, and where to look first.
//
// Pure and free of server imports. The advice is about what to record and what
// to raise an alert on; it never describes how a test is carried out.
import { areaName, type CoverageAreaId } from "./engagementCoverage";

export const DEFENCE_RESPONSES = ["blocked", "alerted", "logged", "not_noticed", "unsure"] as const;
export type DefenceResponse = (typeof DEFENCE_RESPONSES)[number];

export const RESPONSE_LABEL: Readonly<Record<DefenceResponse, string>> = {
  blocked: "Blocked it",
  alerted: "Raised an alert",
  logged: "Recorded, but nobody was told",
  not_noticed: "Nothing noticed it",
  unsure: "We can't tell",
};

export type ActivityForScore = { area: string | null; started_at: string; response: DefenceResponse | null; noticed_at: string | null };

export type DefenceSummary = {
  shared: number;
  answered: number;
  /** Answered with something other than "we can't tell": what the percentage is out of. */
  scored: number;
  noticed: number;
  logged: number;
  missed: number;
  unsure: number;
  /** Share noticed (blocked or alerted) of those scored, 0 to 100. Null with nothing to score. */
  noticedPercent: number | null;
  /** Median minutes from the start of a test to someone noticing. Null when no times were given. */
  medianMinutesToNotice: number | null;
  /** Areas where something went by unseen or unreported, most gaps first. */
  gaps: { area: string | null; name: string; count: number; advice: string }[];
};

const GENERAL_ADVICE = "Keep web server, firewall and sign-in logs for at least 90 days in one place, and send alerts to someone who reads them.";

const ADVICE: Readonly<Record<CoverageAreaId, string>> = {
  INFO: "Record requests at the web server or firewall, and alert when one address asks for many pages that don't exist in a short time.",
  CONF: "Alert on connections to admin pages and management ports from addresses you don't recognise, and on changes to server settings.",
  IDNT: "Alert when many accounts are created or looked up from one address, and when anyone is given an admin role.",
  ATHN: "Alert on repeated failed sign-ins for one account, and on one address failing against many accounts. Turn on two-factor sign-in.",
  ATHZ: "Record every refused request with the account that made it, and alert when one account is refused many times.",
  SESS: "Record sign-ins and sign-outs with their address, and alert when one session appears from two places at once.",
  INPV: "Turn on a web application firewall in blocking mode, and alert on the requests it rejects and on a sudden rise in server errors.",
  ERRH: "Alert on a sudden rise in server errors, and send error details to your logs rather than to visitors.",
  CRYP: "Watch certificate expiry and changes, and alert on connections using outdated encryption.",
  BUSL: "Record each step of payments and other important processes, and alert when steps are skipped or repeated unusually.",
  CLNT: "Turn on Content Security Policy reporting, and review what browsers report as blocked.",
  APIT: "Record API calls with the key or account behind them, set rate limits, and alert when one caller goes over them.",
  AOBJ: "Record which account asked for which record, and alert when one account asks for many that aren't its own.",
  AAUT: "Alert on repeated refused keys or tokens, and on one key used from many addresses.",
  APRP: "Record rejected fields in API calls, and review which fields each call returns.",
  ARES: "Set rate and size limits on every API call, and alert when a caller keeps reaching them.",
  AFUN: "Record every call to an admin function, and alert when an ordinary account tries one.",
  AFLO: "Watch the pace of orders, bookings and similar processes, and alert when one caller is faster than a person could be.",
  ASSR: "Record the outside addresses your API contacts, and alert on any that isn't expected.",
  ACFG: "Alert on changes to API gateway and server settings, and on calls using methods you don't offer.",
  AINV: "Keep a list of every API version you run, and alert on traffic to one that should be switched off.",
  AUPS: "Record failures and unexpected replies from other companies' APIs, and alert on a sudden change.",
  CIAM: "Alert on sign-ins to the main cloud account, on new admin users and keys, and on sign-ins without two-factor.",
  CSTO: "Alert when stored files are made public, and keep a record of who opens sensitive ones.",
  CNET: "Alert when a firewall rule opens a service to the whole internet, and keep network flow records.",
  CLOG: "Send the cloud account's activity record to a place its administrators can't delete from, and alert if it stops.",
  CMON: "Turn on the provider's own threat alerts, and send them to someone who reads them.",
  CCMP: "Alert when a server or container starts with a public address, or runs an image you haven't approved.",
  CDAT: "Record database sign-ins, and alert on connections from outside your own network.",
  CKEY: "Alert when a key or secret is read by something new, or reaches its change date.",
};

/** What to record and alert on for an area, or general advice when the entry has none. */
export function defenceAdvice(area: string | null): string {
  return (area && (ADVICE as Record<string, string | undefined>)[area]) || GENERAL_ADVICE;
}

function median(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

export function summariseDefence(activity: readonly ActivityForScore[]): DefenceSummary {
  const count = (...r: DefenceResponse[]) => activity.filter((a) => a.response !== null && r.includes(a.response)).length;
  const noticed = count("blocked", "alerted");
  const logged = count("logged");
  const missed = count("not_noticed");
  const unsure = count("unsure");
  const scored = noticed + logged + missed;

  const minutes = activity
    .filter((a) => (a.response === "blocked" || a.response === "alerted") && a.noticed_at)
    .map((a) => (Date.parse(a.noticed_at as string) - Date.parse(a.started_at)) / 60_000)
    .filter((m) => Number.isFinite(m) && m >= 0);
  const mid = median(minutes);

  const gapCounts = new Map<string | null, number>();
  for (const a of activity) {
    if (a.response !== "logged" && a.response !== "not_noticed") continue;
    const key = areaName(a.area) ? a.area : null;
    gapCounts.set(key, (gapCounts.get(key) ?? 0) + 1);
  }
  const gaps = [...gapCounts.entries()]
    .map(([area, n]) => ({ area, name: areaName(area) ?? "General", count: n, advice: defenceAdvice(area) }))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));

  return {
    shared: activity.length,
    answered: scored + unsure,
    scored,
    noticed,
    logged,
    missed,
    unsure,
    noticedPercent: scored === 0 ? null : Math.round((noticed / scored) * 100),
    medianMinutesToNotice: mid === null ? null : Math.round(mid),
    gaps,
  };
}

/** "45 minutes", "3 hours", "2 days": rounded, for a person to read. */
export function describeMinutes(minutes: number): string {
  const say = (n: number, unit: string) => `${n} ${unit}${n === 1 ? "" : "s"}`;
  if (minutes < 1) return "under a minute";
  if (minutes < 90) return say(Math.round(minutes), "minute");
  if (minutes < 48 * 60) return say(Math.round(minutes / 60), "hour");
  return say(Math.round(minutes / 1440), "day");
}
