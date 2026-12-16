// The multi-client view's shapes and words (docs/THREAT-WATCH.md §18 phase 6).
// Pure, and safe in the browser: the page, the CSV and the Agency portfolio
// report all take their wording from here, so they can't disagree.
//
// The rules that must hold in every one of them:
//   - a number is only ever a number we read. What couldn't be read says
//     Couldn't check; a threat nobody has checked yet says so. Neither is 0
//   - what a client's own plan doesn't include says so, rather than nothing
//   - nothing says "safe"
import { csvCell } from "../csv";
import type { ThreatSeverity } from "./catalogue";
import type { PooledMetrics } from "./timeline";

/** "own" leaves out everyone else's account, for an API key: those need a logged-in person. */
export type PortfolioScope = "all" | "own";

/** What a client's own plan lets its threats show: everything, counts only, nothing, or we couldn't read the plan. */
export type ClientAccess = "full" | "counts" | "none" | "unread";

export type PortfolioThreat = {
  slug: string;
  name: string;
  severity: ThreatSeverity;
  cves: string[];
  /** False when the threat has no rules yet, so nobody can be checked for it automatically. */
  checkable: boolean;
};

export type PortfolioCell = {
  exposed: number;
  possibly: number;
  notSeen: number;
  /** Assets whose check failed with no earlier answer to show. */
  couldntCheck: number;
  /** Exposed or possibly exposed, but the latest check failed. */
  checkFailed: number;
  fixed: number;
  /** Past its deadline and not fixed. Null when `overdue` on the client isn't "ok". */
  overdue: number | null;
  updatedAt: string;
};

export type PortfolioClient = {
  ownerId: string;
  /** The account's email, or a stand-in when it has none we can read. */
  label: string;
  own: boolean;
  role: string;
  canAct: boolean;
  access: ClientAccess;
  /** Whether the counts below were read. Always false without access. */
  countsRead: boolean;
  /** Overdue counts: read, not on the client's plan, or unreadable. */
  overdue: "ok" | "plan" | "unread";
  /** By threat slug. A threat with no entry hasn't been checked for this client yet. */
  cells: Record<string, PortfolioCell>;
  totals: ClientTotals | null;
};

export type ClientTotals = {
  exposed: number;
  possibly: number;
  couldntCheck: number;
  checkFailed: number;
  overdue: number | null;
  /** Threats with at least one Exposed asset. */
  threatsExposed: number;
  /** Threats we can check for but haven't yet. */
  unchecked: number;
  /** Threats with an answer. 0 means nothing here has been checked. */
  checked: number;
};

export type Portfolio = {
  generatedAt: string;
  /** False when the list of teams couldn't be read: clients are missing from this page. */
  clientsRead: boolean;
  threats: PortfolioThreat[];
  clients: PortfolioClient[];
};

export type ClientMetrics = {
  ownerId: string;
  label: string;
  own: boolean;
  /** "plan": fix times are on Pro and up on the client's own plan. */
  state: "ok" | "plan" | "unread";
  metrics: PooledMetrics | null;
};

export type PortfolioMetricsView = {
  periodDays: number;
  clientsRead: boolean;
  clients: ClientMetrics[];
  /** Every client we could read, pooled. Null when there were none. */
  overall: PooledMetrics | null;
};

export const COULDNT_CHECK = "Couldn't check";
export const NOT_CHECKED_YET = "Not checked yet";
export const ON_PRO = "On Pro and above";
export const NO_PLAN = "Not on a paid plan";
export const READ_ONLY = "Read only";
export const CAN_ACT = "Can make changes";
export const roleText = (c: Pick<PortfolioClient, "own" | "canAct">) => (c.own ? "Your account" : c.canAct ? CAN_ACT : READ_ONLY);

/** Pure: one client's totals over the threats on the board. */
export function clientTotals(cells: Record<string, PortfolioCell>, threats: readonly PortfolioThreat[], overdueRead: boolean): ClientTotals {
  const t: ClientTotals = { exposed: 0, possibly: 0, couldntCheck: 0, checkFailed: 0, overdue: overdueRead ? 0 : null, threatsExposed: 0, unchecked: 0, checked: 0 };
  for (const threat of threats) {
    const c = cells[threat.slug];
    if (!c) {
      if (threat.checkable) t.unchecked++;
      continue;
    }
    t.checked++;
    t.exposed += c.exposed;
    t.possibly += c.possibly;
    t.couldntCheck += c.couldntCheck;
    t.checkFailed += c.checkFailed;
    if (c.exposed > 0) t.threatsExposed++;
    if (t.overdue !== null) t.overdue += c.overdue ?? 0;
  }
  return t;
}

export type Answer = "exposed" | "possibly_exposed" | "error" | "not_seen" | "none";

/** Pure: how one client stands on one threat, in the board's words. "none" has no verdict to show. */
export function cellAnswer(client: PortfolioClient, threat: PortfolioThreat): { answer: Answer; text: string } {
  if (client.access === "none") return { answer: "none", text: NO_PLAN };
  if (client.access === "unread" || !client.countsRead) return { answer: "error", text: COULDNT_CHECK };
  const c = client.cells[threat.slug];
  if (!c) return { answer: "none", text: threat.checkable ? NOT_CHECKED_YET : "No automatic check yet" };
  if (c.exposed > 0) return { answer: "exposed", text: "Exposed" };
  if (c.possibly > 0) return { answer: "possibly_exposed", text: "Possibly exposed" };
  if (c.couldntCheck > 0) return { answer: "error", text: COULDNT_CHECK };
  if (c.notSeen > 0) return { answer: "not_seen", text: "Not seen" };
  return { answer: "none", text: "Nothing to check" };
}

/** A count from a client's summary, or the words for why there isn't one. */
export function countText(client: PortfolioClient, value: (t: ClientTotals) => number): string {
  if (client.access === "none") return NO_PLAN;
  if (client.access === "unread" || !client.countsRead || !client.totals) return COULDNT_CHECK;
  return client.totals.checked === 0 ? NOT_CHECKED_YET : String(value(client.totals));
}

/** The overdue count, for the whole client or one threat, or why there isn't one. */
export function overdueText(client: PortfolioClient, threat?: PortfolioThreat): string {
  if (client.access === "none") return NO_PLAN;
  if (client.access === "unread" || client.overdue === "unread" || !client.countsRead || !client.totals) return COULDNT_CHECK;
  if (client.overdue === "plan") return ON_PRO;
  if (threat) {
    const c = client.cells[threat.slug];
    return c ? String(c.overdue ?? 0) : cellAnswer(client, threat).text;
  }
  return client.totals.checked === 0 ? NOT_CHECKED_YET : String(client.totals.overdue ?? 0);
}

const unreadRank = (c: PortfolioClient) => (c.access === "none" ? 2 : c.access === "unread" || !c.countsRead ? 0 : 1);

/**
 * Pure: who needs attention first. Exposed, then overdue, then possibly
 * exposed; a client we couldn't read comes before one with nothing found, and
 * one with no plan comes last.
 */
export function byNeed(a: PortfolioClient, b: PortfolioClient): number {
  const x = a.totals;
  const y = b.totals;
  return (
    (y?.exposed ?? 0) - (x?.exposed ?? 0) ||
    (y?.overdue ?? 0) - (x?.overdue ?? 0) ||
    (y?.possibly ?? 0) - (x?.possibly ?? 0) ||
    unreadRank(a) - unreadRank(b) ||
    (y?.couldntCheck ?? 0) - (x?.couldntCheck ?? 0) ||
    a.label.localeCompare(b.label)
  );
}

export type ThreatTally = { exposed: number; possibly: number; couldntCheck: number; overdue: number; unchecked: number; notSeen: number; noPlan: number };

/** Pure: how many clients stand where on one threat. */
export function tallyThreat(threat: PortfolioThreat, clients: readonly PortfolioClient[]): ThreatTally {
  const t: ThreatTally = { exposed: 0, possibly: 0, couldntCheck: 0, overdue: 0, unchecked: 0, notSeen: 0, noPlan: 0 };
  for (const c of clients) {
    const { answer } = cellAnswer(c, threat);
    if (c.access === "none") t.noPlan++;
    else if (answer === "exposed") t.exposed++;
    else if (answer === "possibly_exposed") t.possibly++;
    else if (answer === "error") t.couldntCheck++;
    else if (answer === "not_seen") t.notSeen++;
    else if (!c.cells[threat.slug]) t.unchecked++;
    if ((c.cells[threat.slug]?.overdue ?? 0) > 0) t.overdue++;
  }
  return t;
}

const accounts = (n: number) => `${n} ${n === 1 ? "account" : "accounts"}`;

/** "2 accounts exposed, 1 couldn't be checked." */
export function tallyText(threat: PortfolioThreat, t: ThreatTally): string {
  const parts = [
    t.exposed > 0 && `${accounts(t.exposed)} exposed`,
    t.possibly > 0 && `${accounts(t.possibly)} possibly exposed`,
    t.overdue > 0 && `${accounts(t.overdue)} past the deadline`,
    t.couldntCheck > 0 && `${accounts(t.couldntCheck)} we couldn't check`,
    t.unchecked > 0 && threat.checkable && `${accounts(t.unchecked)} not checked yet`,
    t.noPlan > 0 && `${accounts(t.noPlan)} without a paid plan`,
  ].filter(Boolean);
  const seen = parts.length > 0 ? `${parts.join(", ")}.` : "";
  if (!threat.checkable) return `We can't check for this threat automatically yet. ${seen}`.trim();
  if (seen) return seen;
  return t.notSeen > 0 ? "Not seen on any account we checked. That isn't proof it's absent." : "Nothing to check on any account yet.";
}

// ---- CSV ------------------------------------------------------------------------------------

export const PORTFOLIO_CSV_COLUMNS = ["Account", "Your access", "Threat", "Severity", "CVEs", "Answer", "Exposed", "Possibly exposed", "Not seen", "Couldn't check", "Latest check failed", "Confirmed fixed", "Overdue", "Counts last changed"] as const;

/** One row per client and threat. A cell we couldn't read says so in words, never 0 or blank. */
export function portfolioCsv(p: Portfolio): string {
  const lines = [PORTFOLIO_CSV_COLUMNS.map(csvCell).join(",")];
  for (const client of p.clients) {
    for (const threat of p.threats) {
      const c = client.countsRead ? client.cells[threat.slug] : undefined;
      const { text } = cellAnswer(client, threat);
      const counts = c ? [c.exposed, c.possibly, c.notSeen, c.couldntCheck, c.checkFailed, c.fixed].map(String) : Array<string>(6).fill(text);
      lines.push([client.label, roleText(client), threat.name, threat.severity, threat.cves.join(" "), text, ...counts, overdueText(client, threat), c?.updatedAt ?? ""].map(csvCell).join(","));
    }
  }
  return `${lines.join("\r\n")}\r\n`;
}
